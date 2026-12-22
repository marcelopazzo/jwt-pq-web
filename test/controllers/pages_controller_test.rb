require "test_helper"

class PagesControllerTest < ActionDispatch::IntegrationTest
  PAGES = {
    "/" => "Post-quantum JWT for Ruby",
    "/quickstart" => "Quickstart",
    "/algorithms" => "Algorithms",
    "/hybrid" => "Hybrid: composite ML-DSA",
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

  test "GET /hybrid covers composite ML-DSA as experimental" do
    get "/hybrid"
    %w[ML-DSA-44-ES256 ML-DSA-65-ES256 ML-DSA-65-ES384 ML-DSA-87-ES384 ML-DSA-44-Ed25519].each do |alg|
      assert_match "<code>#{alg}</code>", response.body
    end
    assert_match "JWT::PQ::CompositeKey.generate", response.body
    assert_match "revision&nbsp;07", response.body
  end

  test "GET /quickstart documents thumbprint URIs and stale_if_error" do
    get "/quickstart"
    assert_match "jwk_thumbprint_uri", response.body
    assert_match "stale_if_error", response.body
  end

  test "GET /quickstart recommends JWKSet.loader with a narrow rescue" do
    get "/quickstart"
    assert_match "JWT::PQ::JWKSet.loader", response.body
    assert_match "min_refresh_interval", response.body
    assert_match "rescue JWT::PQ::JWKSFetchError, JWT::PQ::KeyError", response.body
    assert_no_match "rescue JWT::PQ::Error", response.body
  end

  test "GET /quickstart pins jwt-pq 0.13 and points EdDSA+ML-DSA-* users to MIGRATING.md" do
    get "/quickstart"
    assert_match 'gem "jwt-pq", "~&gt; 0.13"', response.body
    assert_match "MIGRATING.md#from-eddsaml-dsa--to-composite-ml-dsa", response.body
    assert_no_match 'gem "jwt-eddsa"', response.body
    assert_match "Upgrading to 0.12", response.body
    assert_match "Upgrading to 0.13", response.body
    assert_no_match "will be removed in a later release", response.body
    assert_match "JWT::PQ::CompositeKey", response.body
    assert_no_match "when EdDSA&nbsp;+&nbsp;ML-DSA beats", response.body
  end

  test "GET /hybrid installs jwt-pq 0.13 with no extra gem" do
    get "/hybrid"
    assert_match 'gem "jwt-pq", "~&gt; 0.13"', response.body
    assert_no_match 'gem "ed25519"', response.body
    assert_no_match 'gem "jwt-eddsa"', response.body
  end

  test "home, footer and descriptions name composite ML-DSA, not hybrid EdDSA+ML-DSA" do
    %w[/ /debugger /quickstart].each do |path|
      get path
      assert_match "composite ML-DSA", response.body, path
      assert_no_match(/hybrid\s+EdDSA/, response.body, path)
      assert_no_match "&middot; EdDSA+ML-DSA", response.body, path
    end
    get "/"
    assert_match "jwx-go/compsig", response.body
  end

  test "footer names the jwt-pq version the site runs" do
    get "/"
    assert_match "jwt-pq #{JWT::PQ::VERSION}", response.body
  end

  test "GET /quickstart documents backends, seeds, private-key formats and ruby-jwt JWKs" do
    get "/quickstart"
    assert_match "JWT_PQ_BACKEND=openssl bundle install", response.body
    assert_match "JWT::PQ.backend", response.body
    assert_match "CMake &ge; 3.15 to build the bundled liboqs", response.body
    assert_match "ruby-jwt &ge; 3.3.1", response.body
    assert_match "bundle config build.jwt-pq JWT_PQ_USE_SYSTEM_LIBRARIES=1", response.body
    assert_no_match "bundle config build.jwt-pq --use-system-libraries", response.body
    assert_match "Upgrading to 0.10", response.body
    assert_match "Upgrading to 0.11", response.body
    assert_match "The bundled liboqs is now 0.17.0", response.body
    assert_match "gem install jwt-pq --platform ruby", response.body
    assert_match "bundle lock --add-platform x86_64-linux", response.body
    assert_match "JWT::PQ::Key.from_seed(:ml_dsa_65, seed)", response.body
    assert_match "JWT::PQ.seed_keygen_available?", response.body
    assert_match "RFC&nbsp;9881", response.body
    assert_match "one-time deprecation warning", response.body
    assert_match "JWT::JWK::Set.new", response.body
    assert_match "algorithms: %w[RS256 ML-DSA-65], jwks: jwks", response.body
    assert_match "https://docs.jwt-pq.marcelopazzo.com", response.body
  end

  test "GET /quickstart says when ruby-jwt's own ML-DSA is enough and how to use both" do
    get "/quickstart"
    assert_select "h2#do-you-need-jwt-pq"
    assert_select "h2#with-ruby-jwt-ml-dsa"
    assert_match "ruby-jwt has its own ML-DSA since 3.5.0", response.body
    assert_match "OpenSSL::PKey.read(pq_key.private_to_pem)", response.body
    get "/"
    assert_select "a[href=?]", "/quickstart#do-you-need-jwt-pq"
  end

  test "in-page links on the docs pages have a target" do
    %w[/quickstart /algorithms /hybrid /security].each do |path|
      get path
      css_select("a[href^='#']").each { |link| assert_select link["href"] }
    end
    get "/algorithms"
    assert_select "h2#performance"
  end

  test "GET /quickstart pins the algorithm in every JWT.decode that verifies" do
    get "/quickstart"
    code = response.body.scan(%r{<pre><code>(.*?)</code></pre>}m).flatten.join("\n")
    calls = code.scan(/JWT\.decode\((?:[^()]|\([^()]*\))*\)/m)
    verifying = calls.reject { |call| call.include?(", false)") }
    assert verifying.size >= 4
    verifying.each { |call| assert_match "algorithms:", call }
    assert_no_match(/algorithms: \[header/, code)
  end

  test "GET /security covers key checks, public-only JWKS import and destroy! per backend" do
    get "/security"
    assert_match "KeyMismatchError", response.body
    assert_match "public_only: true", response.body
    assert_match(/with the OpenSSL\s+backend/, response.body)
    assert_match(/overwrites the private key and its seed in\s+place/, response.body)
  end

  test "GET /security covers composite keys" do
    get "/security"
    assert_match "Composite degradation", response.body
    assert_match "is the composite <code>alg</code>", response.body
    assert_match(/drops\s+its ECDSA or Ed25519 key/, response.body)
    assert_match "not strongly unforgeable", response.body
    assert_no_match "Hybrid degradation", response.body
    assert_no_match "wipes the Ed25519 seed", response.body
  end

  test "GET /algorithms and /hybrid no longer report a private-key divergence" do
    %w[/algorithms /hybrid].each do |path|
      get path
      assert_no_match "does not yet", response.body, path
    end
    get "/algorithms"
    assert_match "75 NIST ACVP", response.body
  end

  test "GET /algorithms has the 0.12 benchmark and the composite algorithms" do
    get "/algorithms"
    assert_match "M4&nbsp;Max", response.body
    assert_match "liboqs&nbsp;0.17.0", response.body
    assert_no_match "i9-9880H", response.body
    assert_match "3.5 to 4.1 times", response.body
    assert_no_match "EdDSA+ML-DSA", response.body
    %w[ML-DSA-44-ES256 ML-DSA-65-ES256 ML-DSA-65-ES384 ML-DSA-87-ES384 ML-DSA-44-Ed25519].each do |alg|
      assert_match "<code>#{alg}</code>", response.body
    end
    assert_match "jwx-go/compsig", response.body
    assert_select ".prose-doc a[href=?]", "/hybrid"
  end

  test "no page documents the removed EdDSA+ML-DSA-* mode" do
    %w[/ /quickstart /algorithms /hybrid /security /debugger].each do |path|
      get path
      assert_no_match "HybridKey", response.body, path
      assert_no_match "hybrid_algorithm", response.body, path
      assert_no_match 'gem "ed25519"', response.body, path
      assert_no_match "pq_alg", response.body, path
      # /quickstart keeps one pointer to MIGRATING.md in its 0.13 upgrade note.
      assert_no_match "EdDSA+ML-DSA", response.body, path unless path == "/quickstart"
    end
  end
end
