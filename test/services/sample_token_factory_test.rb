require "test_helper"

class SampleTokenFactoryTest < ActiveSupport::TestCase
  SampleTokenFactory::ALGORITHMS.each do |id, alg|
    test "builds a verifiable #{alg} sample" do
      sample = SampleTokenFactory.new(id).call
      assert_equal alg, sample[:algorithm]
      assert sample[:token].present?
      assert_equal "AKP", sample[:jwk][:kty]
      assert_equal alg, sample[:jwk][:alg]
      refute sample[:jwk].key?(:priv)

      key = JWT::PQ::JWK.import(sample[:jwk])
      _payload, header = JWT.decode(sample[:token], key, true, algorithms: [ alg ])
      assert_equal alg, header["alg"]
    end
  end

  test "builds composite samples with a CompositeKey" do
    sample = SampleTokenFactory.new("ml_dsa_65_es256").call
    assert_kind_of JWT::PQ::CompositeKey, JWT::PQ::JWK.import(sample[:jwk])
  end

  test "destroys the signing key after a composite sample" do
    generated = []
    klass = JWT::PQ::CompositeKey.singleton_class
    klass.alias_method :__test_original_generate, :generate
    klass.define_method(:generate) { |alg| __test_original_generate(alg).tap { |key| generated << key } }

    SampleTokenFactory.new("ml_dsa_44_ed25519").call

    assert_equal 1, generated.size
    refute generated.first.private?
  ensure
    klass.alias_method :generate, :__test_original_generate
    klass.remove_method :__test_original_generate
  end

  test "rejects an unknown sample id" do
    assert_raises(ArgumentError) { SampleTokenFactory.new("hybrid_ml_dsa_65") }
  end
end
