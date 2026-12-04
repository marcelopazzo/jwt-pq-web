require "test_helper"

class HealthControllerTest < ActionDispatch::IntegrationTest
  test "returns ok" do
    get up_url
    assert_response :success
    assert_equal "ok", response.body
  end

  test "returns 503 when the ML-DSA backend cannot be loaded" do
    with_ml_dsa_backend_unavailable { get up_url }
    assert_response :service_unavailable
    assert_equal "ML-DSA backend unavailable", response.body
  end
end
