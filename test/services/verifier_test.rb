require "test_helper"

class VerifierTest < ActiveSupport::TestCase
  ALLOWED = %w[ML-DSA-44 ML-DSA-65 ML-DSA-87].freeze

  test "verifies a good token against a matching JWK" do
    fixture = jwt_pq_fixture(:ml_dsa_65)
    result = Verifier.new(
      token: fixture[:token],
      pubkey: JSON.generate(fixture[:jwk]),
      allowed_algs: ALLOWED
    ).call

    assert result.valid
    assert_equal :ok, result.http_status
    assert_equal "ML-DSA-65", result.body[:algorithm]
  end

  test "reports the key's RFC 7638 thumbprint and RFC 9278 thumbprint URI" do
    fixture = jwt_pq_fixture(:ml_dsa_65)
    result = Verifier.new(
      token: fixture[:token],
      pubkey: JSON.generate(fixture[:jwk]),
      allowed_algs: ALLOWED
    ).call

    thumbprint = fixture[:jwk][:kid]
    assert_equal thumbprint, result.body.dig(:key, :thumbprint)
    assert_equal "urn:ietf:params:oauth:jwk-thumbprint:sha-256:#{thumbprint}",
      result.body.dig(:key, :thumbprint_uri)
  end

  test "returns signature_mismatch for tampered token" do
    fixture = jwt_pq_fixture(:ml_dsa_65)
    parts = fixture[:token].split(".")
    tampered = [ parts[0], parts[1], Base64.urlsafe_encode64("nope", padding: false) ].join(".")

    result = Verifier.new(
      token: tampered,
      pubkey: JSON.generate(fixture[:jwk]),
      allowed_algs: ALLOWED
    ).call

    assert_equal false, result.valid
    assert_equal :ok, result.http_status
    assert_equal "signature_mismatch", result.body[:error]
  end

  test "returns invalid_jwk_json when JWK is not JSON" do
    fixture = jwt_pq_fixture(:ml_dsa_65)
    result = Verifier.new(
      token: fixture[:token],
      pubkey: "not a json",
      allowed_algs: ALLOWED
    ).call

    assert_equal false, result.valid
    assert_equal :unprocessable_entity, result.http_status
    assert_equal "invalid_jwk_json", result.body[:error]
  end

  test "returns disallowed_algorithm when alg is not in allowlist" do
    hs_token = JWT.encode({ sub: "x" }, "secret", "HS256")
    fixture = jwt_pq_fixture(:ml_dsa_65)

    result = Verifier.new(
      token: hs_token,
      pubkey: JSON.generate(fixture[:jwk]),
      allowed_algs: ALLOWED
    ).call

    assert_equal false, result.valid
    assert_equal :unprocessable_entity, result.http_status
    assert_equal "disallowed_algorithm", result.body[:error]
  end

  test "rejects padded base64 in pub as invalid_jwk with an actionable message" do
    fixture = jwt_pq_fixture(:ml_dsa_65)
    jwk = jwt_pq_public_jwk(:ml_dsa_65).merge(pub: Base64.urlsafe_encode64(Base64.urlsafe_decode64(fixture[:jwk][:pub])))
    assert jwk[:pub].end_with?("="), "ML-DSA-65 public keys need padding in padded base64"

    result = Verifier.new(token: fixture[:token], pubkey: JSON.generate(jwk), allowed_algs: ALLOWED).call

    assert_equal false, result.valid
    assert_equal :unprocessable_entity, result.http_status
    assert_equal "invalid_jwk", result.body[:error]
    assert_match(/'pub'.*unpadded URL-safe base64/, result.body[:detail])
  end

  test "rejects the standard base64 alphabet in pub as invalid_jwk" do
    fixture = jwt_pq_fixture(:ml_dsa_65)
    pub = fixture[:jwk][:pub]
    assert_match(/[-_]/, pub, "fixture pub should contain a URL-safe-only character")
    jwk = jwt_pq_public_jwk(:ml_dsa_65).merge(pub: pub.tr("-_", "+/"))

    result = Verifier.new(token: fixture[:token], pubkey: JSON.generate(jwk), allowed_algs: ALLOWED).call

    assert_equal :unprocessable_entity, result.http_status
    assert_equal "invalid_jwk", result.body[:error]
    assert_match(/'pub'.*unpadded URL-safe base64/, result.body[:detail])
  end

  test "rejects whitespace inside pub as invalid_jwk" do
    fixture = jwt_pq_fixture(:ml_dsa_65)
    pub = fixture[:jwk][:pub]
    jwk = jwt_pq_public_jwk(:ml_dsa_65).merge(pub: pub.scan(/.{1,64}/).join("\n"))

    result = Verifier.new(token: fixture[:token], pubkey: JSON.generate(jwk), allowed_algs: ALLOWED).call

    assert_equal :unprocessable_entity, result.http_status
    assert_equal "invalid_jwk", result.body[:error]
  end

  test "ignores a pasted priv and verifies with the public key only" do
    fixture = jwt_pq_fixture(:ml_dsa_65)
    # A priv that does not belong to pub: importing it would raise
    # KeyMismatchError, so a valid result shows it was never imported.
    other_seed = Base64.urlsafe_encode64(SecureRandom.bytes(32), padding: false)
    jwk = fixture[:jwk].merge(priv: other_seed)

    result = Verifier.new(token: fixture[:token], pubkey: JSON.generate(jwk), allowed_algs: ALLOWED).call

    assert result.valid
    assert_equal :ok, result.http_status
  end

  test "reports a missing ML-DSA backend as 503, not as a bad key or signature" do
    fixture = jwt_pq_fixture(:ml_dsa_65)

    result = with_ml_dsa_backend_unavailable do
      Verifier.new(token: fixture[:token], pubkey: JSON.generate(fixture[:jwk]), allowed_algs: ALLOWED).call
    end

    assert_equal false, result.valid
    assert_equal :service_unavailable, result.http_status
    assert_equal "backend_unavailable", result.body[:error]
    refute result.body.key?(:detail)
  end
end
