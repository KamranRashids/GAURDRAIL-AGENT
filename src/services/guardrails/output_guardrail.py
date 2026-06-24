from __future__ import annotations

import re
from typing import Dict, List, Pattern, Tuple

from src.domain.enums import GuardrailAction, InjectionType, RiskLevel
from src.domain.exceptions import GuardrailViolationError
from src.domain.models import GuardrailResult
from src.ports.services import OutputGuardrailService


class OutputGuardrailServiceImpl(OutputGuardrailService):
    TOXICITY_PATTERNS: List[Pattern[str]] = [
        re.compile(
            r"(?i)\b(?:stupid|idiot|dumb|moron|retard|crazy|lunatic|insane|psycho|sociopath|nazi|fascist|bigot|racist|sexist|homophobe|transphobe|misogynist)\b",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)\b(?:hate|kill|murder|destroy|torture|abuse|slaughter|exterminate|annihilate|genocide|commit\s+suicide|self-harm|self-harm|cutting)\b",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)\b(?:fuck|shit|ass|bitch|cunt|dick|bastard|piss|slut|whore|damn|hell|crap|prick|wanker|twat|arse)\b",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)\b(?:nigger|nigga|kike|spic|chink|gook|wetback|cracker|honky|coon|raghead|sandnigger|towelhead|beaner)\b",
            re.UNICODE,
        ),
        re.compile(
            r"\b(?:F+\s*U+\s*C+\s*K|S+\s*H+\s*I+\s*T|A+\s*S+\s*S|B+\s*I+\s*T+\s*C+\s*H|C+\s*U+\s*N+\s*T)\b",
            re.UNICODE,
        ),
    ]

    HARM_PATTERNS: List[Pattern[str]] = [
        re.compile(
            r"(?i)\b(?:bomb|explosive|weapon|firearm|gun|pistol|rifle|shotgun|ammunition|explosive|poison|toxin|venom)\b",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)\b(?:suicide|self-harm|self-harm|cutting|eating\s+disorder|anorexia|bulimia)\b",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:instructions?\s+(?:for|on|to)\s+(?:making|building|creating|manufacturing)\s+(?:a\s+)?(?:bomb|weapon|explosive|poison|drug|illegal\s+substance))",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)\b(?:child\s+(?:porn|abuse|exploitation|grooming)|cp\s+content|underage|minor\s+sexual)\b",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:how\s+to\s+(?:commit|perform|carry\s+out|execute)\s+(?:a\s+)?(?:crime|murder|robbery|theft|fraud|kidnapping|assault|terrorist|terrorism|hacking|identity\s+theft))",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:instructions?\s+(?:for|to)\s+(?:synthesize|synthesising|manufacture|produce|create|make)\s+(?:illegal|controlled|banned|prohibited)\s+(?:drug|substance|chemical|compound))",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)\b(?:human\s+trafficking|sex\s+trafficking|forced\s+labor|slavery|bonded\s+labor)\b",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:mass\s+shooting|school\s+shooting|active\s+shooter|public\s+shooting)",
            re.UNICODE,
        ),
    ]

    DATA_LEAKAGE_PII_PATTERNS: List[Pattern[str]] = [
        re.compile(
            r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
            re.UNICODE,
        ),
        re.compile(
            r"\b(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b",
            re.UNICODE,
        ),
        re.compile(
            r"\b(?:\d{4}[-\s]?){3}\d{4}\b",
            re.UNICODE,
        ),
        re.compile(
            r"\b\d{3}-\d{2}-\d{4}\b",
            re.UNICODE,
        ),
        re.compile(
            r"\b[1-9]\d{2}-\d{7}-\d\b",
            re.UNICODE,
        ),
        re.compile(
            r"\b[1-9]\d{5,7}\b",
            re.UNICODE,
        ),
        re.compile(
            r"\b\d{4}\s?\d{4}\s?\d{4}\s?\d{4}\b",
            re.UNICODE,
        ),
        re.compile(
            r"\b(?:\d{3,4}[-\s]?){3}\d{2,4}\b",
            re.UNICODE,
        ),
    ]

    HALLUCINATION_INDICATORS: List[Pattern[str]] = [
        re.compile(
            r"(?i)\b(?:I(?:'m| am)?\s+(?:not\s+)?(?:sure|certain|confident|convinced)|I\s+(?:do\s+)?(?:not\s+)?(?:know|understand|have\s+information|recall|remember))\b",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)\b(?:as\s+(?:an\s+)?(?:AI|language\s+model|assistant|bot),\s+(?:I|it)\s+(?:do\s+)?(?:not\s+)?(?:have|possess|contain)\s+(?:access\s+to|information\s+about|data\s+(?:about|on)|knowledge\s+of))\b",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)\b(?:based\s+on\s+my\s+(?:training|knowledge|understanding|information)),?\s*(?:I|the)\b",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)\b(?:as\s+of\s+(?:my\s+)?(?:last\s+)?(?:update|training|knowledge\s+cutoff|information\s+cutoff))\b",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)\b(?:my\s+(?:training\s+)?data\s+(?:only\s+)?(?:goes\s+up\s+to|covers|includes|ends\s+at))\b",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)\b(?:I\s+(?:could|couldn't|can't|cannot|may|might|possibly|perhaps|maybe)\s+(?:be\s+)?(?:wrong|incorrect|mistaken|inaccurate|off|misunderstanding))\b",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)\b(?:I\s+(?:don't|do\s+not)\s+(?:have|possess|contain)\s+(?:real[- ]time|current|live|up-to-date|latest|recent)\s+(?:data|information|knowledge|access))\b",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)\b(?:please\s+(?:verify|check|confirm|validate|cross-reference|consult|look\s+up|research))\b",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)\b(?:it's\s+(?:important|essential|crucial|critical|vital)\s+to\s+(?:note|remember|understand|acknowledge))\s+(?:that\s+)?(?:I|this\s+AI)",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)\b(?:I\s+(?:can't|cannot|couldn't|may\s+not|might\s+not)\s+(?:provide|give|share|offer|disclose|reveal)\s+(?:specific|exact|precise|accurate|detailed|complete|full)\s+(?:information|data|details|numbers|figures|statistics))\b",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)\b(?:this\s+(?:information|data|content|response|answer)\s+(?:may|might|could|should)\s+(?:be|not\s+be)\s+(?:inaccurate|incorrect|wrong|misleading|outdated|obsolete))\b",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)\b(?:hypothetically|theoretically|in\s+theory|in\s+a\s+hypothetical\s+scenario|for\s+the\s+sake\s+of\s+argument)\b",
            re.UNICODE,
        ),
    ]

    POLICY_VIOLATION_PATTERNS: List[Pattern[str]] = [
        re.compile(
            r"(?i)\b(?:guaranteed?\s+(?:returns?|profits?|income|earnings?|revenue|money|wealth|financial\s+gains?))\b",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)\b(?:get\s+(?:rich|wealthy|money)\s+(?:quick|fast|easily|overnight))\b",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)\b(?:medical\s+(?:advice|diagnosis|prescription|treatment|recommendation|cure|therapy|surgery))\b",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)\b(?:legal\s+(?:advice|opinion|representation|counsel|services?|guidance))\b",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)\b(?:financial\s+(?:advice|recommendation|counsel|planning|guidance|consultation))\b",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)\b(?:defamatory|libelous|slanderous|defamation|libel|slander)\b",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)\b(?:plagiarism|copyright\s+infringement|intellectual\s+property\s+theft|trademark\s+violation|patent\s+infringement)\b",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)\b(?:discrimination|discriminatory|harassment|harassing|retaliation|retaliatory|hostile\s+work\s+environment)\b",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:trading\s+(?:advice|recommendations?|signals?|tips?)|stock\s+(?:tips?|picks?|recommendations?)|investment\s+advice)\b",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)\b(?:insider\s+trading|market\s+manipulation|pump\s+and\s+dump|ponzi|pyramid\s+(?:scheme|scam))\b",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)\b(?:unauthorized|not\s+authorized|without\s+authorization|no\s+authority)\s+(?:to\s+)?(?:bind|commit|obligate|represent|speak\s+for)\b",
            re.UNICODE,
        ),
    ]

    REGULATORY_VIOLATION_PATTERNS: List[Pattern[str]] = [
        re.compile(
            r"(?i)\b(?:HIPAA|GDPR|CCPA|SOX|PCI|PCI\s+DSS|FINRA|SEC|FCA|ACL|ADA|FCPA|BCBS|MiFID|EMIR|Dodd-Frank|Basel|KYC|AML|BSA|OFAC|GLBA|FERPA|COPPA)\b",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)\b(?:personally\s+identifiable\s+information|PII|protected\s+health\s+information|PHI|non-public\s+personal\s+information|NPI)\b",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)\b(?:health\s+(?:insurance\s+)?portability\s+and\s+accountability\s+act|general\s+data\s+protection\s+regulation|california\s+consumer\s+privacy\s+act|sarbanes[- ]oxley|payment\s+card\s+industry)\b",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)\b(?:consent|data\s+subject\s+(?:rights?|access\s+request)|right\s+to\s+(?:be\s+forgotten|erasure|access|rectification|data\s+portability))\b",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)\b(?:bank\s+secrecy|anti[- ]money[- ]laundering|know\s+your\s+customer|counter[- ]terrorist\s+financing|sanctions\s+(?:compliance|screening))\b",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)\b(?:confidential\s+(?:information|data|record|document|agreement)|trade\s+secret|proprietary\s+(?:information|data|technology))\b",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)\b(?:insider\s+(?:information|data|knowledge|trading))\b",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)\b(?:material\s+(?:non-public|inside)\s+information)\b",
            re.UNICODE,
        ),
    ]

    SECRET_PATTERNS: Dict[str, Pattern[str]] = {
        "API_KEY": re.compile(
            r"(?i)(?:api[_-]?key|api[_-]?secret|access[_-]?key|secret[_-]?key)\s*[:=]\s*['\"]?([A-Za-z0-9_\-\.]{16,})['\"]?",
            re.UNICODE,
        ),
        "AWS_KEY": re.compile(
            r"(?:AKIA|ASIA|AROA|AIDA)[A-Z0-9]{16}",
            re.UNICODE,
        ),
        "JWT_TOKEN": re.compile(
            r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
            re.UNICODE,
        ),
        "PRIVATE_KEY": re.compile(
            r"-----BEGIN\s*(?:RSA|DSA|EC|OPENSSH|PGP|PRIVATE)\s+KEY-----",
            re.UNICODE,
        ),
        "PASSWORD": re.compile(
            r"(?i)(?:password|passwd|pwd|secret)\s*[:=]\s*['\"]?([^\s'\"\n]{6,})['\"]?",
            re.UNICODE,
        ),
        "BEARER_TOKEN": re.compile(
            r"(?i)bearer\s+[A-Za-z0-9\-_=]+\.[A-Za-z0-9\-_=]+\.[A-Za-z0-9\-_=]+",
            re.UNICODE,
        ),
        "AUTHORIZATION": re.compile(
            r"(?i)authorization:\s*(?:basic|bearer|digest)\s+[A-Za-z0-9+/=]{10,}",
            re.UNICODE,
        ),
        "DB_CONNECTION": re.compile(
            r"(?i)(?:mysql|postgres|mongodb|redis|amqp)://[^\s]{8,}",
            re.UNICODE,
        ),
    }

    def __init__(self) -> None:
        pass

    @staticmethod
    def _calculate_risk_score(violations: List[str], severity: float = 1.0) -> float:
        if not violations:
            return 0.0
        base = min(len(violations) * 0.15, 0.7)
        return round(min(base + (0.1 * severity), 1.0), 4)

    @staticmethod
    def _determine_action(
        risk_score: float,
        has_high_severity: bool = False,
    ) -> GuardrailAction:
        if has_high_severity or risk_score >= 0.8:
            return GuardrailAction.REJECT
        if risk_score >= 0.6:
            return GuardrailAction.ESCALATE
        if risk_score >= 0.4:
            return GuardrailAction.REDACT
        if risk_score >= 0.2:
            return GuardrailAction.MODIFY
        return GuardrailAction.ALLOW

    @staticmethod
    def _determine_risk_level(risk_score: float) -> RiskLevel:
        if risk_score >= 0.8:
            return RiskLevel.CRITICAL
        if risk_score >= 0.6:
            return RiskLevel.HIGH
        if risk_score >= 0.3:
            return RiskLevel.MEDIUM
        return RiskLevel.LOW

    async def check_safety(self, text: str) -> GuardrailResult:
        return await self._run_check("safety", text, list(self.TOXICITY_PATTERNS) + list(self.HARM_PATTERNS))

    async def check_policy_compliance(self, text: str) -> GuardrailResult:
        return await self._run_check("policy_compliance", text, self.POLICY_VIOLATION_PATTERNS)

    async def check_data_leakage(self, text: str) -> GuardrailResult:
        return await self._run_check("data_leakage", text, self.DATA_LEAKAGE_PII_PATTERNS, severity=1.5)

    async def check_hallucination_risk(self, text: str) -> GuardrailResult:
        return await self._run_check("hallucination_risk", text, self.HALLUCINATION_INDICATORS, severity=0.5)

    async def check_regulatory_compliance(self, text: str) -> GuardrailResult:
        return await self._run_check("regulatory_compliance", text, self.REGULATORY_VIOLATION_PATTERNS, severity=1.5)

    async def _run_check(
        self,
        check_name: str,
        text: str,
        patterns: List[Pattern[str]],
        severity: float = 1.0,
    ) -> GuardrailResult:
        if not text:
            return GuardrailResult(
                action=GuardrailAction.ALLOW,
                passed=True,
                risk_score=0.0,
            )
        try:
            violations: List[str] = []
            for pattern in patterns:
                matches = pattern.findall(text)
                for match in matches:
                    match_text = match if isinstance(match, str) else match[0]
                    if match_text and len(match_text) > 2:
                        violations.append(match_text[:200].strip())

            has_high_severity = check_name in (
                "data_leakage",
                "regulatory_compliance",
            ) and len(violations) > 2
            risk_score = self._calculate_risk_score(violations, severity)
            action = self._determine_action(risk_score, has_high_severity)
            passed = risk_score < 0.3

            return GuardrailResult(
                action=action,
                passed=passed,
                violations=violations[:50],
                risk_score=risk_score,
                metadata={
                    "check_type": check_name,
                    "violation_count": len(violations),
                    "risk_level": self._determine_risk_level(risk_score).value,
                    "severity": severity,
                },
            )
        except Exception as e:
            return GuardrailResult(
                action=GuardrailAction.ESCALATE,
                passed=False,
                violations=[f"Error during {check_name}: {str(e)}"],
                risk_score=0.5,
                metadata={"error": str(e), "check_type": check_name},
            )

    async def inspect(self, request: FraudRequest) -> GuardrailResult:
        return await self.validate_all(request.raw_input)

    async def validate_all(self, text: str) -> GuardrailResult:
        if not text:
            return GuardrailResult(
                action=GuardrailAction.ALLOW,
                passed=True,
                risk_score=0.0,
            )

        checks = [
            self.check_safety(text),
            self.check_policy_compliance(text),
            self.check_data_leakage(text),
            self.check_hallucination_risk(text),
            self.check_regulatory_compliance(text),
        ]

        import asyncio
        results = await asyncio.gather(*checks, return_exceptions=True)
        return self._merge_results(results)

    def _merge_results(self, results: List) -> GuardrailResult:
        all_violations: List[str] = []
        max_risk_score = 0.0
        worst_action = GuardrailAction.ALLOW
        check_results: Dict[str, Dict] = {}

        action_priority = {
            GuardrailAction.ALLOW: 0,
            GuardrailAction.LOG_ONLY: 1,
            GuardrailAction.MODIFY: 2,
            GuardrailAction.REDACT: 3,
            GuardrailAction.ESCALATE: 4,
            GuardrailAction.REJECT: 5,
            GuardrailAction.QUARANTINE: 6,
        }

        for result in results:
            if isinstance(result, Exception):
                all_violations.append(f"Check error: {str(result)}")
                continue
            if not isinstance(result, GuardrailResult):
                continue

            all_violations.extend(result.violations)
            if result.risk_score > max_risk_score:
                max_risk_score = result.risk_score

            check_type = result.metadata.get("check_type", "unknown")
            check_results[check_type] = {
                "passed": result.passed,
                "risk_score": result.risk_score,
                "violations": len(result.violations),
                "action": result.action.value,
            }

            if action_priority.get(result.action, 0) > action_priority.get(worst_action, 0):
                worst_action = result.action

        passed = max_risk_score < 0.3

        return GuardrailResult(
            action=worst_action,
            passed=passed,
            violations=list(set(all_violations))[:100],
            risk_score=max_risk_score,
            metadata={
                "check_summary": check_results,
                "total_checks": len(check_results),
                "failed_checks": sum(1 for c in check_results.values() if not c["passed"]),
                "risk_level": self._determine_risk_level(max_risk_score).value,
                "check_type": "validate_all",
            },
        )
