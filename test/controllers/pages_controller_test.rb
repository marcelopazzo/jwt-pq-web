require "test_helper"

class PagesControllerTest < ActionDispatch::IntegrationTest
  PAGES = {
    "/" => "Post-quantum JWT for Ruby",
    "/quickstart" => "Quickstart",
    "/algorithms" => "Algorithms",
    "/hybrid" => "Hybrid EdDSA + ML-DSA",
    "/security" => "Security",
    "/debugger" => "JWT debugger"
  }.freeze

  PAGES.each do |path, heading|
    test "GET #{path} returns success and contains heading" do
      get path
      assert_response :success
      assert_match heading, response.body
    end
  end

  test "GET /debugger says a pasted priv is not used" do
    get "/debugger"
    assert_match(/is dropped\s+before import/, response.body)
  end

  test "GET /hybrid warns against reusing the component keys" do
    get "/hybrid"
    assert_match "Do not reuse the component keys", response.body
    assert_no_match "will change to follow", response.body
  end

  test "GET /quickstart documents thumbprint URIs and stale_if_error" do
    get "/quickstart"
    assert_match "jwk_thumbprint_uri", response.body
    assert_match "stale_if_error", response.body
  end
end
