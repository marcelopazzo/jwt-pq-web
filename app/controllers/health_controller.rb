# Kamal's proxy only routes to a new container once /up succeeds. Since
# jwt-pq 0.8.0 the ML-DSA backend (liboqs) is loaded at the first ML-DSA
# operation instead of at `require`, so an image without a usable liboqs
# would boot and answer "ok" here while every /verify failed. Selecting the
# backend loads it, and a failure keeps the container out of rotation.
class HealthController < ApplicationController
  def show
    JWT::PQ.backend
    render plain: "ok"
  rescue JWT::PQ::BackendError => e
    Rails.logger.error("ML-DSA backend unavailable: #{e.class}: #{e.message}")
    render plain: "ML-DSA backend unavailable", status: :service_unavailable
  end
end
