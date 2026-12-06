# Loads or generates a long-lived ML-DSA-65 JWKS signing key on a persistent
# volume and returns a public JWK set. The private key stays on disk with
# 0600 permissions and is never served over HTTP, and nothing in the app
# reads it back: only the public file is loaded.
#
# Since jwt-pq 0.8.0 the private JWK holds the 32-byte seed as `priv`
# (RFC 9964 section 4). A file written by an earlier version holds the
# expanded private key instead; it is left as it is until the next rotation.
class JwksKeyStore
  class << self
    # Returns the current JWK Set with public keys only.
    def current_jwks
      { keys: [ public_jwk ] }
    end

    # Returns the public JWK (no `priv`) used by the site.
    def public_jwk
      ensure_key!
      JSON.parse(File.read(public_path), symbolize_names: true)
    end

    # Replaces the persisted key pair with a new one. Used by
    # `lib/tasks/jwks.rake`. The files are swapped in place, so readers see
    # either the old pair or the new one, never a missing file.
    def rotate!
      with_lock { generate! }
    end

    private

    def ensure_key!
      return if key_present?

      # Puma workers and parallel test processes can all find the files
      # missing at once. The lock makes one of them generate the pair and
      # the others pick it up on the re-check.
      with_lock { generate! unless key_present? }
    end

    def key_present?
      File.exist?(public_path) && File.exist?(private_path)
    end

    def with_lock
      FileUtils.mkdir_p(storage_dir)
      File.open(lock_path, File::RDWR | File::CREAT, 0o600) do |lock|
        lock.flock(File::LOCK_EX)
        yield
      end
    end

    def generate!
      key = JWT::PQ::Key.generate(:ml_dsa_65)
      jwk = JWT::PQ::JWK.new(key)
      # Export both before writing either: the private export raises
      # KeyError for a key without a seed, and a public file without its
      # private pair would be regenerated on the next request.
      public_json = JSON.pretty_generate(jwk.export)
      private_json = JSON.pretty_generate(jwk.export(include_private: true))

      # Private first: once the public file exists the pair counts as present.
      atomic_write(private_path, private_json, 0o600)
      atomic_write(public_path, public_json, 0o644)
    ensure
      key&.destroy!
    end

    # Writes to a temp file in the same directory and renames it over the
    # target, so a concurrent reader never sees a partial or empty file. The
    # temp file is created with `mode`, so the private key is never readable
    # by others, not even briefly.
    def atomic_write(path, content, mode)
      tmp_path = path.dirname.join(".#{path.basename}.#{Process.pid}.#{SecureRandom.hex(8)}.tmp")
      File.open(tmp_path, File::WRONLY | File::CREAT | File::EXCL, mode) do |file|
        file.write(content)
        file.flush
        file.fsync
      end
      File.chmod(mode, tmp_path)
      File.rename(tmp_path, path)
    ensure
      File.delete(tmp_path) if tmp_path && File.exist?(tmp_path)
    end

    def storage_dir
      Pathname.new(ENV.fetch("JWKS_STORAGE_DIR", Rails.root.join("storage").to_s))
    end

    def public_path
      storage_dir.join("jwks_public.json")
    end

    def private_path
      storage_dir.join("jwks_private.json")
    end

    def lock_path
      storage_dir.join("jwks.lock")
    end
  end
end
