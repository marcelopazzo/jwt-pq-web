# Generates an ephemeral key, signs a non-expiring demo payload, and returns
# the matching public JWK so adopters can paste both into the debugger and
# see a successful verification.
#
# A sample id is the JOSE `alg` in lower case with underscores: `ml_dsa_65`
# for ML-DSA-65, `ml_dsa_65_es256` for the composite ML-DSA-65-ES256. The
# composite algorithms (draft-ietf-jose-pq-composite-sigs, experimental since
# jwt-pq 0.12.0) use `JWT::PQ::CompositeKey`, which exports as an `AKP` JWK
# through `JWT::PQ::JWK` like an ML-DSA key. The deprecated `EdDSA+ML-DSA-*`
# hybrid has no JWK form, so it has no sample.
class SampleTokenFactory
  ALGORITHMS = {
    "ml_dsa_44" => "ML-DSA-44",
    "ml_dsa_65" => "ML-DSA-65",
    "ml_dsa_87" => "ML-DSA-87",
    "ml_dsa_44_es256" => "ML-DSA-44-ES256",
    "ml_dsa_65_es256" => "ML-DSA-65-ES256",
    "ml_dsa_65_es384" => "ML-DSA-65-ES384",
    "ml_dsa_87_es384" => "ML-DSA-87-ES384",
    "ml_dsa_44_ed25519" => "ML-DSA-44-Ed25519"
  }.freeze

  def initialize(alg_id)
    @alg = ALGORITHMS.fetch(alg_id.to_s) do
      raise ArgumentError, "Unknown sample id: #{alg_id.inspect}"
    end
  end

  def call
    key = generate_key
    token = JWT.encode(sample_payload, key, @alg)
    jwk = JWT::PQ::JWK.new(key).export
    { token: token, jwk: jwk, algorithm: @alg }
  ensure
    key&.destroy!
  end

  private

  def generate_key
    if JWT::PQ::CompositeKey::ALGORITHMS.include?(@alg)
      JWT::PQ::CompositeKey.generate(@alg)
    else
      JWT::PQ::Key.generate(@alg)
    end
  end

  def sample_payload
    {
      iss: "https://jwt-pq.marcelopazzo.com",
      sub: "sample-user",
      iat: Time.now.to_i,
      note: "This is a public demo token — not secret, not authoritative."
    }
  end
end
