require "test_helper"

class JwksKeyStoreTest < ActiveSupport::TestCase
  setup do
    @storage_dir = Dir.mktmpdir("jwks-test")
    ENV["JWKS_STORAGE_DIR"] = @storage_dir
    # Files do not exist yet, so the next call should generate them.
  end

  teardown do
    FileUtils.remove_entry(@storage_dir) if @storage_dir && File.exist?(@storage_dir)
    ENV.delete("JWKS_STORAGE_DIR")
  end

  test "generates a fresh key on first access" do
    jwks = JwksKeyStore.current_jwks
    assert_equal 1, jwks[:keys].size
    key = jwks[:keys].first
    assert_equal "AKP", key[:kty]
    assert_equal "ML-DSA-65", key[:alg]
    assert key[:pub].present?
    assert key[:kid].present?
    refute key.key?(:priv)
  end

  test "persists keys across calls" do
    first = JwksKeyStore.public_jwk
    second = JwksKeyStore.public_jwk
    assert_equal first[:kid], second[:kid]
  end

  test "writes private key with 0600 permissions" do
    JwksKeyStore.current_jwks
    private_path = File.join(@storage_dir, "jwks_private.json")
    assert File.exist?(private_path)
    mode = File.stat(private_path).mode & 0o777
    assert_equal 0o600, mode
  end

  test "rotate! changes the kid" do
    old_kid = JwksKeyStore.public_jwk[:kid]
    JwksKeyStore.rotate!
    new_kid = JwksKeyStore.public_jwk[:kid]
    refute_equal old_kid, new_kid
  end

  test "writes the private JWK in the RFC 9964 seed form matching the public JWK" do
    public_jwk = JwksKeyStore.public_jwk
    private_jwk = JSON.parse(File.read(File.join(@storage_dir, "jwks_private.json")), symbolize_names: true)

    assert_equal 32, Base64.urlsafe_decode64(private_jwk[:priv]).bytesize
    assert_equal public_jwk[:pub], private_jwk[:pub]

    key = JWT::PQ::JWK.import(private_jwk)
    assert key.private?
    assert_equal public_jwk[:kid], key.jwk_thumbprint
  ensure
    key&.destroy!
  end

  test "concurrent first access from several processes yields one complete key pair" do
    readers = 4.times.map do
      reader, writer = IO.pipe
      pid = fork do
        reader.close
        writer.write(JwksKeyStore.public_jwk[:kid])
      rescue StandardError => e
        writer.write("error: #{e.class}: #{e.message}")
      ensure
        writer.close
        exit!(0)
      end
      writer.close
      [ pid, reader ]
    end

    kids = readers.map do |pid, reader|
      kid = reader.read
      reader.close
      Process.wait(pid)
      kid
    end

    assert_equal 1, kids.uniq.size, "expected one kid, got #{kids.inspect}"
    assert_equal JwksKeyStore.public_jwk[:kid], kids.first
  end

  test "rotate! replaces the files in place and leaves no temp files behind" do
    JwksKeyStore.public_jwk
    public_path = File.join(@storage_dir, "jwks_public.json")
    old_inode = File.stat(public_path).ino

    JwksKeyStore.rotate!

    refute_equal old_inode, File.stat(public_path).ino
    assert_equal 0o600, File.stat(File.join(@storage_dir, "jwks_private.json")).mode & 0o777
    assert_empty Dir.glob(File.join(@storage_dir, "*.tmp"), File::FNM_DOTMATCH)
  end
end
