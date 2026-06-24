import pytest
from src.domain.enums import PolicyType, PolicyStatus
from src.domain.models import PolicyRule
from src.domain.exceptions import ResourceNotFoundError, ValidationError


class TestPolicyEngine:

    @pytest.mark.asyncio
    async def test_create_policy(self, policy_engine):
        policy = PolicyRule(
            policy_id="new-pol-001",
            policy_type=PolicyType.FRAUD,
            name="Test Policy",
            description="A test policy",
            conditions={"rule": "amount > 100", "rules": {"amount": {"min": 100}}},
            actions={"decision": "BLOCK"},
            priority=50,
        )
        created = await policy_engine.create_policy(policy)
        assert created.policy_id == "new-pol-001"
        assert created.name == "Test Policy"

    @pytest.mark.asyncio
    async def test_get_policy_by_id(self, policy_engine):
        policy = PolicyRule(
            policy_id="get-test-pol",
            policy_type=PolicyType.SECURITY,
            name="Get Test",
            description="",
        )
        await policy_engine.create_policy(policy)
        found = await policy_engine.get_policy_by_id("get-test-pol")
        assert found is not None
        assert found.policy_id == "get-test-pol"

    @pytest.mark.asyncio
    async def test_get_policy_not_found(self, policy_engine):
        found = await policy_engine.get_policy_by_id("nonexistent")
        assert found is None

    @pytest.mark.asyncio
    async def test_update_policy(self, policy_engine):
        policy = PolicyRule(
            policy_id="update-pol", policy_type=PolicyType.FRAUD, name="Original", description="",
        )
        await policy_engine.create_policy(policy)
        policy.name = "Updated Name"
        updated = await policy_engine.update_policy(policy)
        assert updated.name == "Updated Name"

    @pytest.mark.asyncio
    async def test_update_nonexistent_policy(self, policy_engine):
        policy = PolicyRule(
            policy_id="no-exist", policy_type=PolicyType.FRAUD, name="Fail", description="",
        )
        with pytest.raises(ResourceNotFoundError):
            await policy_engine.update_policy(policy)

    @pytest.mark.asyncio
    async def test_delete_policy(self, policy_engine):
        policy = PolicyRule(
            policy_id="del-pol", policy_type=PolicyType.FRAUD, name="Delete Me", description="",
        )
        await policy_engine.create_policy(policy)
        await policy_engine.delete_policy("del-pol")
        found = await policy_engine.get_policy_by_id("del-pol")
        assert found is None

    @pytest.mark.asyncio
    async def test_list_policies(self, policy_engine):
        for i in range(5):
            p = PolicyRule(
                policy_id=f"list-pol-{i}", policy_type=PolicyType.FRAUD, name=f"Policy {i}", description="",
            )
            await policy_engine.create_policy(p)
        policies = await policy_engine.list_policies()
        assert len(policies) >= 5

    @pytest.mark.asyncio
    async def test_list_policies_by_type(self, policy_engine):
        await policy_engine.create_policy(
            PolicyRule(policy_id="f1", policy_type=PolicyType.FRAUD, name="F1", description=""),
        )
        await policy_engine.create_policy(
            PolicyRule(policy_id="s1", policy_type=PolicyType.SECURITY, name="S1", description=""),
        )
        fraud_policies = await policy_engine.list_policies(policy_type=PolicyType.FRAUD)
        assert all(p.policy_type == PolicyType.FRAUD for p in fraud_policies)

    @pytest.mark.asyncio
    async def test_evaluate_policy_expression_true(self, policy_engine):
        policy = PolicyRule(
            policy_id="eval-true", policy_type=PolicyType.FRAUD, name="Eval True", description="",
            conditions={"rule": "amount > 100"},
        )
        context = {"amount": 500, "user_id": "u1"}
        result = await policy_engine.evaluate_policy(policy, context)
        assert result is True

    @pytest.mark.asyncio
    async def test_evaluate_policy_expression_false(self, policy_engine):
        policy = PolicyRule(
            policy_id="eval-false", policy_type=PolicyType.FRAUD, name="Eval False", description="",
            conditions={"rule": "amount > 100"},
        )
        context = {"amount": 50, "user_id": "u1"}
        result = await policy_engine.evaluate_policy(policy, context)
        assert result is False

    @pytest.mark.asyncio
    async def test_evaluate_policy_complex_expression(self, policy_engine):
        policy = PolicyRule(
            policy_id="eval-complex", policy_type=PolicyType.FRAUD, name="Complex", description="",
            conditions={"rule": "amount > 100 and risk_score >= 50 or user_tier == 'vip'"},
        )
        context1 = {"amount": 200, "risk_score": 30, "user_tier": "standard"}
        assert await policy_engine.evaluate_policy(policy, context1) is False
        context2 = {"amount": 50, "risk_score": 70, "user_tier": "standard"}
        assert await policy_engine.evaluate_policy(policy, context2) is False
        context3 = {"amount": 200, "risk_score": 50, "user_tier": "standard"}
        assert await policy_engine.evaluate_policy(policy, context3) is True
        context4 = {"amount": 50, "risk_score": 30, "user_tier": "vip"}
        assert await policy_engine.evaluate_policy(policy, context4) is True

    @pytest.mark.asyncio
    async def test_evaluate_policy_empty_conditions(self, policy_engine):
        policy = PolicyRule(
            policy_id="eval-empty", policy_type=PolicyType.FRAUD, name="Empty", description="",
            conditions={},
        )
        result = await policy_engine.evaluate_policy(policy, {})
        assert result is True

    @pytest.mark.asyncio
    async def test_get_relevant_policies(self, policy_engine):
        for i in range(3):
            await policy_engine.create_policy(
                PolicyRule(
                    policy_id=f"rel-{i}", policy_type=PolicyType.FRAUD, name=f"Rel {i}", description="",
                    conditions={"rule": "amount > 0"},
                    priority=i * 10,
                )
            )
        context = {"amount": 100, "user_id": "u1"}
        relevant = await policy_engine.get_relevant_policies(context)
        assert len(relevant) > 0

    @pytest.mark.asyncio
    async def test_inactive_policy_excluded(self, policy_engine):
        await policy_engine.create_policy(
            PolicyRule(
                policy_id="inactive-pol", policy_type=PolicyType.FRAUD, name="Inactive", description="",
                status=PolicyStatus.INACTIVE, conditions={"rule": "amount > 0"},
            )
        )
        context = {"amount": 100}
        relevant = await policy_engine.get_relevant_policies(context)
        pol_ids = [p.policy_id for p in relevant]
        assert "inactive-pol" not in pol_ids

    @pytest.mark.asyncio
    async def test_cache_stats(self, policy_engine):
        await policy_engine.create_policy(
            PolicyRule(policy_id="stat-1", policy_type=PolicyType.FRAUD, name="S1", description=""),
        )
        stats = await policy_engine.get_cache_stats()
        assert stats["total_policies"] >= 1
        assert PolicyType.FRAUD.name in stats["policies_by_type"]

    @pytest.mark.asyncio
    async def test_invalid_policy_raises_validation(self, policy_engine):
        with pytest.raises(ValidationError):
            await policy_engine.create_policy(
                PolicyRule(policy_id="", policy_type=PolicyType.FRAUD, name="", description=""),
            )

    @pytest.mark.asyncio
    async def test_policy_conflict_check(self, policy_engine):
        policies = [
            PolicyRule(policy_id="ca", policy_type=PolicyType.FRAUD, name="CA", description="",
                       conditions={"rule": "amount > 100"}),
            PolicyRule(policy_id="cb", policy_type=PolicyType.FRAUD, name="CB", description="",
                       conditions={"rule": "amount > 200"}),
        ]
        conflicts = await policy_engine.check_policy_conflicts(policies)
        assert len(conflicts) > 0

    @pytest.mark.asyncio
    async def test_get_policies_by_jurisdiction(self, policy_engine):
        await policy_engine.create_policy(
            PolicyRule(policy_id="jur-us", policy_type=PolicyType.FRAUD, name="US Policy", description="",
                       jurisdiction="US"),
        )
        await policy_engine.create_policy(
            PolicyRule(policy_id="jur-eu", policy_type=PolicyType.FRAUD, name="EU Policy", description="",
                       jurisdiction="EU"),
        )
        us_policies = await policy_engine.get_policies_by_jurisdiction("US")
        assert len(us_policies) == 1
        assert us_policies[0].policy_id == "jur-us"
