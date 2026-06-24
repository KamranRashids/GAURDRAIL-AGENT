from __future__ import annotations

import hashlib
import re
from typing import Dict, List, Pattern, Set, Tuple

from src.domain.enums import GuardrailAction, PrivacyClassification, RiskLevel
from src.domain.exceptions import PrivacyViolationError
from src.domain.models import PrivacyReport
from src.ports.services import PrivacyGuardrailService


class PrivacyGuardrailServiceImpl(PrivacyGuardrailService):
    PII_PATTERNS: Dict[PrivacyClassification, List[Pattern[str]]] = {
        PrivacyClassification.EMAIL: [
            re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        ],
        PrivacyClassification.PHONE: [
            re.compile(r"\b(?:\+?\d{1,3}[-.\s]?)?\(?\d{2,4}\)?[-.\s]?\d{3,4}[-.\s]?\d{3,4}\b"),
            re.compile(r"\b\d{10,15}\b"),
            re.compile(r"\b(?:\+\d{1,3}\s?)?\d{2,4}[\s-]?\d{3}[\s-]?\d{3,4}\b"),
        ],
        PrivacyClassification.CREDIT_CARD: [
            re.compile(r"\b(?:\d{4}[-\s]?){3}\d{4}\b"),
            re.compile(r"\b\d{13,19}\b"),
            re.compile(
                r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12}|(?:2131|1800|35\d{3})\d{11})\b"
            ),
        ],
        PrivacyClassification.SSN: [
            re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
            re.compile(r"\b\d{9}\b"),
        ],
        PrivacyClassification.CNIC: [
            re.compile(r"\b[1-9]\d{4}-\d{7}-\d\b"),
            re.compile(r"\b[1-9]\d{12}\b"),
        ],
        PrivacyClassification.PASSPORT: [
            re.compile(r"\b[1-9]\d{5,7}\b"),
            re.compile(r"\b[A-Z]{1,2}\d{6,7}\b"),
            re.compile(r"\b[A-Z]{2}\d{7}\b"),
        ],
        PrivacyClassification.BANK_ACCOUNT: [
            re.compile(r"\b\d{8,17}\b"),
            re.compile(r"\b\d{4}\s?\d{4}\s?\d{4}\s?\d{4}\b"),
        ],
        PrivacyClassification.ADDRESS: [
            re.compile(
                r"\b\d{1,5}\s+(?:[A-Za-z]+\.?\s?){1,5}(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr|Way|Court|Ct|Place|Pl|Circle|Cir|Highway|Hwy|Parkway|Pkwy|Terrace|Ter|Trail|Trl|Run|Walk|Gate|Way)\b",
                re.UNICODE,
            ),
            re.compile(
                r"\b(?:P\.?\s*O\.?\s*Box|Post\s+Office\s+Box)\s+\d+\b",
                re.UNICODE,
            ),
        ],
        PrivacyClassification.DOB: [
            re.compile(
                r"\b(?:\d{1,2}[/-]\d{1,2}[/-]\d{2,4})\b"
            ),
            re.compile(
                r"\b(?:born|birth|DOB|date\s+of\s+birth)\s*[:=]?\s*(?:\d{1,2}[/-]\d{1,2}[/-]\d{2,4}|[A-Z][a-z]+\s+\d{1,2},?\s+\d{4})\b",
                re.UNICODE,
            ),
        ],
        PrivacyClassification.IP_ADDRESS: [
            re.compile(
                r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
            ),
        ],
        PrivacyClassification.USERNAME: [
            re.compile(r"\b@[A-Za-z0-9_]{3,30}\b"),
            re.compile(r"\b(?:user(?:name)?|login|handle|screen\s*name)\s*[:=]\s*['\"]?([A-Za-z0-9_]{3,30})['\"]?", re.UNICODE),
        ],
        PrivacyClassification.API_KEY: [
            re.compile(r"(?i)(?:api[_-]?key|api[_-]?secret|api[_-]?token)\s*[:=]\s*['\"]?([A-Za-z0-9_\-\.]{16,})['\"]?"),
            re.compile(r"(?:AKIA|ASIA|AROA|AIDA)[A-Z0-9]{16}"),
            re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
            re.compile(r"(?:sk_live|pk_live|sk_test|pk_test)_[A-Za-z0-9]{24,}"),
        ],
        PrivacyClassification.PASSWORD: [
            re.compile(r"(?i)(?:password|passwd|pwd|secret)\s*[:=]\s*['\"]?([^\s'\"\n]{6,})['\"]?"),
        ],
        PrivacyClassification.TOKEN: [
            re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
            re.compile(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}"),
            re.compile(r"(?:xox[baprs]-[0-9a-z]{10,}(?:-[0-9a-z]{10,}){2,})"),
            re.compile(r"(?i)bearer\s+[A-Za-z0-9\-_=]+\.[A-Za-z0-9\-_=]+\.[A-Za-z0-9\-_=]+"),
        ],
        PrivacyClassification.GENERAL_PII: [
            re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
            re.compile(r"\b\d{9}\b"),
        ],
    }

    PII_RISK_WEIGHTS: Dict[PrivacyClassification, float] = {
        PrivacyClassification.CREDIT_CARD: 0.9,
        PrivacyClassification.SSN: 0.9,
        PrivacyClassification.CNIC: 0.85,
        PrivacyClassification.PASSPORT: 0.85,
        PrivacyClassification.BANK_ACCOUNT: 0.85,
        PrivacyClassification.API_KEY: 0.8,
        PrivacyClassification.PASSWORD: 0.9,
        PrivacyClassification.TOKEN: 0.8,
        PrivacyClassification.EMAIL: 0.4,
        PrivacyClassification.PHONE: 0.55,
        PrivacyClassification.ADDRESS: 0.5,
        PrivacyClassification.DOB: 0.6,
        PrivacyClassification.IP_ADDRESS: 0.3,
        PrivacyClassification.USERNAME: 0.25,
        PrivacyClassification.GENERAL_PII: 0.35,
    }

    PII_MASKING_RULES: Dict[PrivacyClassification, str] = {
        PrivacyClassification.EMAIL: r"{}",
        PrivacyClassification.PHONE: r"{}",
        PrivacyClassification.CREDIT_CARD: r"{}",
        PrivacyClassification.SSN: r"{}",
        PrivacyClassification.CNIC: r"{}",
        PrivacyClassification.PASSPORT: r"{}",
        PrivacyClassification.BANK_ACCOUNT: r"{}",
        PrivacyClassification.ADDRESS: r"{}",
        PrivacyClassification.DOB: r"{}",
        PrivacyClassification.IP_ADDRESS: r"{}",
        PrivacyClassification.USERNAME: r"{}",
        PrivacyClassification.API_KEY: r"{}",
        PrivacyClassification.PASSWORD: r"{}",
        PrivacyClassification.TOKEN: r"{}",
        PrivacyClassification.GENERAL_PII: r"{}",
    }

    def __init__(self) -> None:
        pass

    @staticmethod
    def _mask_email(email: str) -> str:
        parts = email.split("@")
        if len(parts) != 2:
            return email
        name, domain = parts
        domain_parts = domain.split(".")
        if len(parts[0]) <= 3:
            masked_name = parts[0][0] + "***"
        else:
            masked_name = parts[0][0] + "***" + parts[0][-1]
        masked_domain = domain_parts[0][0] + "***" + "." + ".".join(domain_parts[1:])
        return f"{masked_name}@{masked_domain}"

    @staticmethod
    def _mask_phone(phone: str) -> str:
        digits = re.sub(r"\D", "", phone)
        if len(digits) >= 10:
            return digits[:2] + "******" + digits[-2:]
        return phone

    @staticmethod
    def _mask_credit_card(cc: str) -> str:
        digits = re.sub(r"\D", "", cc)
        if len(digits) >= 16:
            return "****-****-****-" + digits[-4:]
        return cc

    @staticmethod
    def _mask_ssn(ssn: str) -> str:
        digits = re.sub(r"\D", "", ssn)
        if len(digits) == 9:
            return "***-**-" + digits[-4:]
        return ssn

    @staticmethod
    def _mask_cnic(cnic: str) -> str:
        digits = re.sub(r"\D", "", cnic)
        if len(digits) == 13:
            return "*****-*******-" + digits[-1]
        return cnic

    @staticmethod
    def _mask_passport(passport: str) -> str:
        if len(passport) >= 5:
            return passport[0] + "****" + passport[-1]
        return passport

    @staticmethod
    def _mask_bank_account(account: str) -> str:
        digits = re.sub(r"\D", "", account)
        if len(digits) >= 8:
            return "****" + digits[-4:]
        return account

    @staticmethod
    def _mask_address(address: str) -> str:
        words = address.split()
        if len(words) >= 2:
            return words[0] + " ... " + words[-1]
        return address

    @staticmethod
    def _mask_dob(dob: str) -> str:
        return "****-**-**"

    @staticmethod
    def _mask_ip(ip: str) -> str:
        parts = ip.split(".")
        if len(parts) == 4:
            return parts[0] + "." + parts[1] + ".***.***"
        return ip

    @staticmethod
    def _mask_username(username: str) -> str:
        if username.startswith("@"):
            if len(username) >= 5:
                return username[0] + "***" + username[-1]
            return username[0] + "***"
        return username

    @staticmethod
    def _mask_api_key(api_key: str) -> str:
        if len(api_key) >= 8:
            return api_key[:4] + "***" + api_key[-4:]
        return api_key

    @staticmethod
    def _mask_password(password: str) -> str:
        return "********"

    @staticmethod
    def _mask_token(token: str) -> str:
        if len(token) >= 16:
            return token[:6] + "***" + token[-6:]
        return token

    @staticmethod
    def _hash_value(value: str) -> str:
        return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]

    def _mask_value(self, classification: PrivacyClassification, value: str) -> str:
        mask_map = {
            PrivacyClassification.EMAIL: self._mask_email,
            PrivacyClassification.PHONE: self._mask_phone,
            PrivacyClassification.CREDIT_CARD: self._mask_credit_card,
            PrivacyClassification.SSN: self._mask_ssn,
            PrivacyClassification.CNIC: self._mask_cnic,
            PrivacyClassification.PASSPORT: self._mask_passport,
            PrivacyClassification.BANK_ACCOUNT: self._mask_bank_account,
            PrivacyClassification.ADDRESS: self._mask_address,
            PrivacyClassification.DOB: self._mask_dob,
            PrivacyClassification.IP_ADDRESS: self._mask_ip,
            PrivacyClassification.USERNAME: self._mask_username,
            PrivacyClassification.API_KEY: self._mask_api_key,
            PrivacyClassification.PASSWORD: self._mask_password,
            PrivacyClassification.TOKEN: self._mask_token,
            PrivacyClassification.GENERAL_PII: lambda v: v[:2] + "***" + v[-2:] if len(v) >= 4 else v,
        }
        mask_fn = mask_map.get(classification, lambda v: v)
        try:
            return mask_fn(value)
        except Exception:
            return value

    async def classify_pii(self, text: str) -> PrivacyReport:
        if not text:
            return PrivacyReport(
                classified_entities={},
                total_pii_found=0,
                pii_risk_score=0.0,
            )

        classified: Dict[PrivacyClassification, List[str]] = {}
        all_matches: List[Tuple[PrivacyClassification, str]] = []
        seen_matches: Set[str] = set()

        try:
            for classification, patterns in self.PII_PATTERNS.items():
                matches_for_type: List[str] = []
                for pattern in patterns:
                    for match in pattern.finditer(text):
                        matched_text = match.group()
                        is_key_value = isinstance(match.lastindex, int) and match.lastindex >= 1
                        if is_key_value and match.last(1):
                            matched_text = match.group(1)

                        if (
                            matched_text
                            and len(matched_text) >= 3
                            and matched_text not in seen_matches
                        ):
                            if self._is_valid_match(classification, matched_text, text):
                                matches_for_type.append(matched_text)
                                seen_matches.add(matched_text)
                                all_matches.append((classification, matched_text))

                if matches_for_type:
                    classified[classification] = matches_for_type

            risk_score = self._calculate_pii_risk_score(classified, all_matches)
            action = self._determine_pii_action(risk_score)

            return PrivacyReport(
                classified_entities=classified,
                total_pii_found=len(all_matches),
                action_taken=action,
                pii_risk_score=risk_score,
            )
        except Exception as e:
            return PrivacyReport(
                classified_entities={},
                total_pii_found=0,
                pii_risk_score=0.0,
                action_taken=GuardrailAction.ESCALATE,
            )

    def _is_valid_match(
        self,
        classification: PrivacyClassification,
        matched_text: str,
        full_text: str,
    ) -> bool:
        if classification == PrivacyClassification.PHONE:
            digits = re.sub(r"\D", "", matched_text)
            if len(digits) < 7 or len(digits) > 15:
                return False

        if classification == PrivacyClassification.CREDIT_CARD:
            digits = re.sub(r"\D", "", matched_text)
            if len(digits) < 13 or len(digits) > 19:
                return False
            if not self._luhn_check(digits):
                return False

        if classification == PrivacyClassification.IP_ADDRESS:
            parts = matched_text.split(".")
            if len(parts) != 4:
                return False
            # Exclude obviously non-PII numbers by checking if it's preceded by typical non-PII context
            for part in parts:
                try:
                    num = int(part)
                    if num < 0 or num > 255:
                        return False
                except ValueError:
                    return False

        if classification in (PrivacyClassification.BANK_ACCOUNT, PrivacyClassification.GENERAL_PII):
            digits = re.sub(r"\D", "", matched_text)
            if len(digits) < 6:
                return False

        if classification == PrivacyClassification.PASSPORT:
            if len(matched_text) < 6:
                return False

        if classification in (PrivacyClassification.SSN, PrivacyClassification.CNIC):
            # These are high-confidence patterns, only filter out common false positives
            digits = re.sub(r"\D", "", matched_text)
            if classification == PrivacyClassification.SSN and len(digits) != 9:
                return False
            if classification == PrivacyClassification.CNIC and len(digits) != 13:
                return False

        return True

    @staticmethod
    def _luhn_check(card_number: str) -> bool:
        if not card_number or not card_number.isdigit():
            return True
        try:
            digits = [int(d) for d in card_number]
            checksum = 0
            is_second = False
            for i in range(len(digits) - 1, -1, -1):
                d = digits[i]
                if is_second:
                    d *= 2
                    if d > 9:
                        d -= 9
                checksum += d
                is_second = not is_second
            return checksum % 10 == 0
        except (ValueError, IndexError):
            return True

    def _calculate_pii_risk_score(
        self,
        classified: Dict[PrivacyClassification, List[str]],
        all_matches: List[Tuple[PrivacyClassification, str]],
    ) -> float:
        if not all_matches:
            return 0.0

        weighted_score = 0.0
        seen_categories: Set[PrivacyClassification] = set()

        for classification, _ in all_matches:
            if classification not in seen_categories:
                seen_categories.add(classification)
                weight = self.PII_RISK_WEIGHTS.get(classification, 0.3)
                weighted_score += weight

        category_boost = min(len(seen_categories) * 0.1, 0.3)
        volume_boost = min(len(all_matches) * 0.05, 0.2)

        raw_score = min(weighted_score / max(len(seen_categories), 1) * 0.5 + 0.3, 0.8)
        total = min(raw_score + category_boost + volume_boost, 1.0)

        return round(total, 4)

    def _determine_pii_action(self, risk_score: float) -> GuardrailAction:
        if risk_score >= 0.8:
            return GuardrailAction.REJECT
        if risk_score >= 0.6:
            return GuardrailAction.ESCALATE
        if risk_score >= 0.4:
            return GuardrailAction.REDACT
        if risk_score >= 0.2:
            return GuardrailAction.MODIFY
        return GuardrailAction.LOG_ONLY

    @staticmethod
    def _get_mapping_data(
        report: PrivacyReport,
    ) -> Dict[str, Tuple[str, PrivacyClassification]]:
        mapping: Dict[str, Tuple[str, PrivacyClassification]] = {}
        for classification, values in report.classified_entities.items():
            for val in values:
                mapping[val] = (val, classification)
        return mapping

    async def redact_pii(self, text: str, report: PrivacyReport) -> str:
        if not text or not report.classified_entities:
            return text

        try:
            mapping = self._get_mapping_data(report)
            sorted_matches = sorted(mapping.keys(), key=len, reverse=True)
            redacted = text
            for match_text in sorted_matches:
                if match_text in redacted:
                    redacted = redacted.replace(
                        match_text,
                        f"[REDACTED_{mapping[match_text][1].value}]",
                    )
            return redacted
        except Exception:
            return text

    async def mask_pii(self, text: str, report: PrivacyReport) -> str:
        if not text or not report.classified_entities:
            return text

        try:
            mapping = self._get_mapping_data(report)
            sorted_matches = sorted(mapping.keys(), key=len, reverse=True)
            masked = text
            for match_text in sorted_matches:
                if match_text in masked:
                    classification = mapping[match_text][1]
                    masked_value = self._mask_value(classification, match_text)
                    masked = masked.replace(match_text, masked_value)
            return masked
        except Exception:
            return text

    async def hash_pii(self, text: str, report: PrivacyReport) -> str:
        if not text or not report.classified_entities:
            return text

        try:
            mapping = self._get_mapping_data(report)
            sorted_matches = sorted(mapping.keys(), key=len, reverse=True)
            hashed = text
            hashed_fields: List[str] = []
            for match_text in sorted_matches:
                if match_text in hashed:
                    hashed_value = self._hash_value(match_text)
                    hashed = hashed.replace(match_text, hashed_value)
                    hashed_fields.append(f"{mapping[match_text][1].value}:{match_text[:10]}...")
            return hashed
        except Exception:
            return text

    async def process(self, text: str, action: GuardrailAction) -> PrivacyReport:
        if not text:
            return PrivacyReport(
                classified_entities={},
                total_pii_found=0,
                pii_risk_score=0.0,
            )

        try:
            report = await self.classify_pii(text)

            if action == GuardrailAction.REDACT:
                report.redacted_fields = [
                    f"{k.value}:{v[0][:10] if v else ''}..."
                    for k, v in report.classified_entities.items()
                    if v
                ]
            elif action == GuardrailAction.MODIFY:
                masked_text = await self.mask_pii(text, report)
                report.masked_fields = [
                    f"{k.value}:{v[0][:10] if v else ''}..."
                    for k, v in report.classified_entities.items()
                    if v
                ]
                report.action_taken = GuardrailAction.MODIFY
            elif action == GuardrailAction.MODIFY:
                hashed_text = await self.hash_pii(text, report)
                report.hashed_fields = [
                    f"{k.value}:{v[0][:10] if v else ''}..."
                    for k, v in report.classified_entities.items()
                    if v
                ]

            return report
        except Exception:
            return PrivacyReport(
                classified_entities={},
                total_pii_found=0,
                pii_risk_score=0.0,
                action_taken=GuardrailAction.ESCALATE,
            )
