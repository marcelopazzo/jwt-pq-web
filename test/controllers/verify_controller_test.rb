require "test_helper"

class VerifyControllerTest < ActionDispatch::IntegrationTest
  setup do
    Rails.cache.clear
  end

  COMPOSITE = %i[ml_dsa_44_es256 ml_dsa_65_es256 ml_dsa_65_es384 ml_dsa_87_es384 ml_dsa_44_ed25519].freeze

  (%i[ml_dsa_44 ml_dsa_65 ml_dsa_87] + COMPOSITE).each do |alg_sym|
    test "happy path for #{alg_sym}" do
      fixture = jwt_pq_fixture(alg_sym)
      post verify_url,
        params: { token: fixture[:token], pubkey: JSON.generate(jwt_pq_public_jwk(alg_sym)) },
        as: :json

      assert_response :success
      body = JSON.parse(response.body)
      assert_equal true, body["valid"]
      assert_equal fixture[:algorithm], body["algorithm"]
    end
  end

  test "bad signature returns 200 with valid false" do
    fixture = jwt_pq_fixture(:ml_dsa_65)
    parts = fixture[:token].split(".")
    tampered = [ parts[0], parts[1], Base64.urlsafe_encode64("bogus" * 100, padding: false) ].join(".")

    post verify_url,
      params: { token: tampered, pubkey: JSON.generate(jwt_pq_public_jwk(:ml_dsa_65)) },
      as: :json

    assert_response :success
    body = JSON.parse(response.body)
    assert_equal false, body["valid"]
    assert_equal "signature_mismatch", body["error"]
  end

  test "tampered composite token returns 200 with signature_mismatch" do
    fixture = jwt_pq_fixture(:ml_dsa_65_es384)
    header, _payload, signature = fixture[:token].split(".")
    forged = Base64.urlsafe_encode64({ sub: "attacker" }.to_json, padding: false)

    post verify_url,
      params: { token: [ header, forged, signature ].join("."), pubkey: JSON.generate(jwt_pq_public_jwk(:ml_dsa_65_es384)) },
      as: :json

    assert_response :success
    body = JSON.parse(response.body)
    assert_equal false, body["valid"]
    assert_equal "signature_mismatch", body["error"]
  end

  test "composite token against a key of another composite alg returns signature_mismatch" do
    fixture = jwt_pq_fixture(:ml_dsa_65_es256)

    post verify_url,
      params: { token: fixture[:token], pubkey: JSON.generate(jwt_pq_public_jwk(:ml_dsa_65_es384)) },
      as: :json

    assert_response :success
    body = JSON.parse(response.body)
    assert_equal false, body["valid"]
    assert_equal "signature_mismatch", body["error"]
  end

  test "the largest composite sample fits the input caps" do
    sample = SampleTokenFactory.new("ml_dsa_87_es384").call
    # The debugger posts the JWK pretty-printed, as JSON.stringify(jwk, null, 2) does.
    pubkey = JSON.pretty_generate(sample[:jwk])
    assert_operator sample[:token].bytesize, :<, VerifyController::MAX_TOKEN_BYTES
    assert_operator pubkey.bytesize, :<, VerifyController::MAX_PUBKEY_BYTES

    post verify_url, params: { token: sample[:token], pubkey: pubkey }, as: :json

    assert_response :success
    assert_equal true, JSON.parse(response.body)["valid"]
  end

  test "malformed JWK returns 422" do
    fixture = jwt_pq_fixture(:ml_dsa_65)
    post verify_url,
      params: { token: fixture[:token], pubkey: "not-json" },
      as: :json

    assert_response :unprocessable_entity
    body = JSON.parse(response.body)
    assert_equal "invalid_jwk_json", body["error"]
  end

  test "padded base64url in the JWK returns 422 invalid_jwk" do
    fixture = jwt_pq_fixture(:ml_dsa_44)
    jwk = jwt_pq_public_jwk(:ml_dsa_44)
    jwk[:pub] = Base64.urlsafe_encode64(Base64.urlsafe_decode64(jwk[:pub]))

    post verify_url, params: { token: fixture[:token], pubkey: JSON.generate(jwk) }, as: :json

    assert_response :unprocessable_entity
    body = JSON.parse(response.body)
    assert_equal "invalid_jwk", body["error"]
    assert_match(/unpadded URL-safe base64/, body["detail"])
  end

  test "disallowed algorithm returns 422" do
    # Sign with HS256 so the header alg is outside the allowlist.
    hs_token = JWT.encode({ sub: "x" }, "secret", "HS256")

    post verify_url,
      params: { token: hs_token, pubkey: JSON.generate(jwt_pq_public_jwk(:ml_dsa_65)) },
      as: :json

    assert_response :unprocessable_entity
    body = JSON.parse(response.body)
    assert_equal "disallowed_algorithm", body["error"]
  end

  test "deprecated EdDSA+ML-DSA-* token returns 422 disallowed_algorithm" do
    key = JWT::PQ::Key.generate(:ml_dsa_65)
    # A token whose header names the old hybrid alg; its signature is never checked.
    segments = [ { alg: "EdDSA+ML-DSA-65", typ: "JWT" }, { sub: "x" } ].map do |part|
      [ JSON.generate(part) ].pack("m0").tr("+/", "-_").delete("=")
    end
    token = [ *segments, "A" * 86 ].join(".")
    pubkey = JSON.generate(JWT::PQ::JWK.new(key).export)

    post verify_url, params: { token: token, pubkey: pubkey }, as: :json

    assert_response :unprocessable_entity
    assert_equal "disallowed_algorithm", JSON.parse(response.body)["error"]
  ensure
    key&.destroy!
  end

  test "oversized token returns 413" do
    post verify_url,
      params: { token: "A" * 20_000, pubkey: JSON.generate(jwt_pq_public_jwk(:ml_dsa_65)) },
      as: :json

    assert_response :content_too_large
    body = JSON.parse(response.body)
    assert_equal "payload_too_large", body["error"]
    assert_equal "token", body["detail"]
  end

  test "oversized pubkey returns 413" do
    fixture = jwt_pq_fixture(:ml_dsa_65)
    post verify_url,
      params: { token: fixture[:token], pubkey: "A" * 10_000 },
      as: :json

    assert_response :content_too_large
    body = JSON.parse(response.body)
    assert_equal "payload_too_large", body["error"]
    assert_equal "pubkey", body["detail"]
  end

  test "missing parameter returns 400" do
    post verify_url, params: {}, as: :json

    assert_response :bad_request
    body = JSON.parse(response.body)
    assert_equal "missing_parameter", body["error"]
  end

  test "rate limit returns 429 after 10 requests" do
    fixture = jwt_pq_fixture(:ml_dsa_65)
    params = { token: fixture[:token], pubkey: JSON.generate(jwt_pq_public_jwk(:ml_dsa_65)) }

    11.times do |i|
      post verify_url, params: params, as: :json
      if i < 10
        assert_response :success, "request #{i + 1} should succeed"
      else
        assert_response :too_many_requests, "request #{i + 1} should be rate-limited"
      end
    end
  end
end
