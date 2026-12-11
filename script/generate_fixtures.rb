# Regenerate test fixtures (signed tokens + matching JWKs) for every
# supported ML-DSA parameter set and composite ML-DSA algorithm. Run once
# and commit the output:
#
#   bundle exec ruby script/generate_fixtures.rb
#
# Pass algorithm names to regenerate only those, for example
# `bundle exec ruby script/generate_fixtures.rb ML-DSA-65-ES256`.
#
# The resulting JWK files include the `priv` field so tests can re-sign
# with the same key if needed. They are public demo keys and must not be
# reused anywhere production-facing.

require "bundler/setup"
require "fileutils"
require "jwt"
require "jwt/pq"
require "json"

ML_DSA = %w[ML-DSA-44 ML-DSA-65 ML-DSA-87].freeze
COMPOSITE = %w[ML-DSA-44-ES256 ML-DSA-65-ES256 ML-DSA-65-ES384 ML-DSA-87-ES384 ML-DSA-44-Ed25519].freeze
FIXTURE_DIR = File.expand_path("../test/fixtures", __dir__)

selected = ARGV.empty? ? ML_DSA + COMPOSITE : ARGV
unknown = selected - (ML_DSA + COMPOSITE)
abort "Unknown algorithm: #{unknown.join(", ")}" if unknown.any?

FileUtils.mkdir_p(FIXTURE_DIR)

selected.each do |alg|
  key = COMPOSITE.include?(alg) ? JWT::PQ::CompositeKey.generate(alg) : JWT::PQ::Key.generate(alg)
  name = alg.downcase.tr("-", "_")
  token = JWT.encode({ sub: "fixture", iat: Time.now.to_i }, key, alg)

  File.write(
    File.join(FIXTURE_DIR, "#{name}.jwk.json"),
    JSON.pretty_generate(JWT::PQ::JWK.new(key).export(include_private: true))
  )
  File.write(File.join(FIXTURE_DIR, "#{name}.token"), token)

  puts "Wrote fixtures for #{alg}"
ensure
  key&.destroy!
end
