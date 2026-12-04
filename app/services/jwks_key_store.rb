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

    # Deletes the persisted key material so the next call regenerates.
    # Used by `lib/tasks/jwks.rake`.
    def rotate!
      File.delete(public_path) if File.exist?(public_path)
      File.delete(private_path) if File.exist?(private_path)
      ensure_key!
    end

    private

    def ensure_key!
      return if File.exist?(public_path) && File.exist?(private_path)

      generate!
    end

    def generate!
      FileUtils.mkdir_p(storage_dir)
      key = JWT::PQ::Key.generate(:ml_dsa_65)
      jwk = JWT::PQ::JWK.new(key)
      # Export both before writing either: the private export raises
      # KeyError for a key without a seed, and a public file without its
      # private pair would be regenerated on the next request.
      public_json = JSON.pretty_generate(jwk.export)
      private_json = JSON.pretty_generate(jwk.export(include_private: true))

      File.write(private_path, private_json)
      File.chmod(0o600, private_path)
      File.write(public_path, public_json)
    ensure
      key&.destroy!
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
  end
end
