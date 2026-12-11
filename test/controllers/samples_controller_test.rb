require "test_helper"

class SamplesControllerTest < ActionDispatch::IntegrationTest
  setup do
    Rails.cache.clear
  end

  test "ML-DSA-65 sample verifies with its own JWK" do
    get sample_url(id: "ml_dsa_65")
    assert_response :success

    body = JSON.parse(response.body, symbolize_names: true)
    assert_equal "ML-DSA-65", body[:algorithm]
    assert body[:token].present?
    assert_equal "AKP", body[:jwk][:kty]

    key = JWT::PQ::JWK.import(body[:jwk])
    decoded, header = JWT.decode(body[:token], key, true, algorithms: [ "ML-DSA-65" ])
    assert_equal "ML-DSA-65", header["alg"]
    assert_equal "sample-user", decoded["sub"]
  end

  test "composite ML-DSA-65-ES256 sample verifies with its own JWK" do
    get sample_url(id: "ml_dsa_65_es256")
    assert_response :success

    body = JSON.parse(response.body, symbolize_names: true)
    assert_equal "ML-DSA-65-ES256", body[:algorithm]
    assert_equal "AKP", body[:jwk][:kty]
    assert_equal "ML-DSA-65-ES256", body[:jwk][:alg]
    refute body[:jwk].key?(:priv)

    key = JWT::PQ::JWK.import(body[:jwk])
    assert_kind_of JWT::PQ::CompositeKey, key
    decoded, header = JWT.decode(body[:token], key, true, algorithms: [ "ML-DSA-65-ES256" ])
    assert_equal "ML-DSA-65-ES256", header["alg"]
    assert_equal "sample-user", decoded["sub"]
  end

  test "every sample id is routed" do
    SampleTokenFactory::ALGORITHMS.each do |id, alg|
      get sample_url(id: id)
      assert_response :success, id
      assert_equal alg, JSON.parse(response.body)["algorithm"]
    end
  end

  test "unknown id returns 404" do
    get "/samples/bogus"
    assert_response :not_found
  end

  test "hybrid id returns 404: EdDSA+ML-DSA-* has no JWK form" do
    get "/samples/hybrid_ml_dsa_65"
    assert_response :not_found
  end
end
