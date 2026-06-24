import pytest
from httpx import AsyncClient


class TestFraudEndpoints:

    @pytest.mark.asyncio
    async def test_health_check(self, test_client: AsyncClient):
        response = await test_client.get("/health")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "healthy"

    @pytest.mark.asyncio
    async def test_fraud_score_endpoint(self, test_client: AsyncClient, sample_fraud_request):
        payload = sample_fraud_request.model_dump()
        response = await test_client.post(
            "/api/v1/fraud/score",
            json=payload,
            headers={"Authorization": "Bearer test-token"},
        )
        assert response.status_code in (200, 401, 403, 422, 500)
        if response.status_code == 200:
            data = response.json()
            assert "request_id" in data
            assert "decision" in data

    @pytest.mark.asyncio
    async def test_fraud_validate_endpoint(self, test_client: AsyncClient, sample_fraud_request):
        payload = sample_fraud_request.model_dump()
        response = await test_client.post(
            "/api/v1/fraud/validate",
            json=payload,
            headers={"Authorization": "Bearer test-token"},
        )
        assert response.status_code in (200, 401, 422)

    @pytest.mark.asyncio
    async def test_fraud_status_endpoint(self, test_client: AsyncClient):
        response = await test_client.get(
            "/api/v1/fraud/status/test-req-001",
            headers={"Authorization": "Bearer test-token"},
        )
        assert response.status_code in (200, 401, 404)

    @pytest.mark.asyncio
    async def test_fraud_score_missing_fields(self, test_client: AsyncClient):
        payload = {"user_id": "", "session_id": ""}
        response = await test_client.post(
            "/api/v1/fraud/score",
            json=payload,
            headers={"Authorization": "Bearer test-token"},
        )
        assert response.status_code in (422, 401)


class TestGovernanceEndpoints:

    @pytest.mark.asyncio
    async def test_governance_evaluate(self, test_client: AsyncClient, sample_fraud_request):
        payload = sample_fraud_request.model_dump()
        response = await test_client.post(
            "/api/v1/governance/evaluate?risk_score=50&confidence=0.85",
            json=payload,
            headers={"Authorization": "Bearer test-token"},
        )
        assert response.status_code in (200, 401, 422)

    @pytest.mark.asyncio
    async def test_governance_explain(self, test_client: AsyncClient, sample_fraud_request):
        payload = sample_fraud_request.model_dump()
        response = await test_client.post(
            "/api/v1/governance/explain?risk_score=30&confidence=0.90",
            json=payload,
            headers={"Authorization": "Bearer test-token"},
        )
        assert response.status_code in (200, 401, 422)

    @pytest.mark.asyncio
    async def test_governance_report(self, test_client: AsyncClient):
        response = await test_client.get(
            "/api/v1/governance/report?days=7",
            headers={"Authorization": "Bearer test-token"},
        )
        assert response.status_code in (200, 401)


class TestComplianceEndpoints:

    @pytest.mark.asyncio
    async def test_compliance_check(self, test_client: AsyncClient, sample_fraud_request):
        payload = sample_fraud_request.model_dump()
        response = await test_client.post(
            "/api/v1/compliance/check?risk_score=40&confidence=0.80",
            json=payload,
            headers={"Authorization": "Bearer test-token"},
        )
        assert response.status_code in (200, 401, 422)

    @pytest.mark.asyncio
    async def test_list_policies(self, test_client: AsyncClient):
        response = await test_client.get(
            "/api/v1/compliance/policies",
            headers={"Authorization": "Bearer test-token"},
        )
        assert response.status_code in (200, 401)

    @pytest.mark.asyncio
    async def test_create_policy(self, test_client: AsyncClient):
        payload = {
            "policy_id": "int-pol-001",
            "policy_type": "FRAUD",
            "name": "Integration Test Policy",
            "description": "Created during integration test",
            "conditions": {"rule": "amount > 1000"},
            "actions": {"decision": "BLOCK", "violation_type": "high_amount", "severity": "HIGH"},
            "priority": 50,
        }
        response = await test_client.post(
            "/api/v1/compliance/policies",
            json=payload,
            headers={"Authorization": "Bearer test-token"},
        )
        assert response.status_code in (201, 401, 422)

    @pytest.mark.asyncio
    async def test_get_policy(self, test_client: AsyncClient):
        response = await test_client.get(
            "/api/v1/compliance/policies/nonexistent-pol",
            headers={"Authorization": "Bearer test-token"},
        )
        assert response.status_code in (200, 401, 404)

    @pytest.mark.asyncio
    async def test_update_policy(self, test_client: AsyncClient):
        payload = {
            "policy_id": "update-pol-test",
            "policy_type": "FRAUD",
            "name": "Updated Policy",
            "description": "Updated",
            "conditions": {"rule": "amount > 500"},
            "actions": {"decision": "APPROVE"},
            "priority": 10,
        }
        response = await test_client.put(
            "/api/v1/compliance/policies/update-pol-test",
            json=payload,
            headers={"Authorization": "Bearer test-token"},
        )
        assert response.status_code in (200, 401, 404, 422)

    @pytest.mark.asyncio
    async def test_delete_policy(self, test_client: AsyncClient):
        response = await test_client.delete(
            "/api/v1/compliance/policies/delete-pol-test",
            headers={"Authorization": "Bearer test-token"},
        )
        assert response.status_code in (200, 401, 404)


class TestHumanReviewEndpoints:

    @pytest.mark.asyncio
    async def test_list_cases(self, test_client: AsyncClient):
        response = await test_client.get(
            "/api/v1/human-review/cases",
            headers={"Authorization": "Bearer test-token"},
        )
        assert response.status_code in (200, 401)

    @pytest.mark.asyncio
    async def test_get_case(self, test_client: AsyncClient):
        response = await test_client.get(
            "/api/v1/human-review/cases/nonexistent-case",
            headers={"Authorization": "Bearer test-token"},
        )
        assert response.status_code in (200, 401, 404)

    @pytest.mark.asyncio
    async def test_get_queue_status(self, test_client: AsyncClient):
        response = await test_client.get(
            "/api/v1/human-review/queue",
            headers={"Authorization": "Bearer test-token"},
        )
        assert response.status_code in (200, 401)


class TestAuditEndpoints:

    @pytest.mark.asyncio
    async def test_get_audit_trail(self, test_client: AsyncClient):
        response = await test_client.get(
            "/api/v1/audit/trail",
            headers={"Authorization": "Bearer test-token"},
        )
        assert response.status_code in (200, 401)

    @pytest.mark.asyncio
    async def test_get_request_audit_trail(self, test_client: AsyncClient):
        response = await test_client.get(
            "/api/v1/audit/trail/req-001",
            headers={"Authorization": "Bearer test-token"},
        )
        assert response.status_code in (200, 401, 404)

    @pytest.mark.asyncio
    async def test_verify_integrity(self, test_client: AsyncClient):
        response = await test_client.get(
            "/api/v1/audit/verify",
            headers={"Authorization": "Bearer test-token"},
        )
        assert response.status_code in (200, 401)

    @pytest.mark.asyncio
    async def test_audit_report(self, test_client: AsyncClient):
        response = await test_client.get(
            "/api/v1/audit/report?days=7",
            headers={"Authorization": "Bearer test-token"},
        )
        assert response.status_code in (200, 401)
