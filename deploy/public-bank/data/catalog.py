"""Meridian demo bank's bounded service catalogue. Each tuple names an owned resource."""
from collections import Counter
from dataclasses import dataclass

RUN = "run-public-bank-v1"

TRANSFER = ("transfer-service", "POST", "/v1/transfers")
PARTNER = ("partner-service", "GET", "/open-banking/v1/accounts/{accountId}")
IDENTITY = ("identity-service", "POST", "/v1/identity/verifications")
LEDGER = ("ledger-service", "POST", "/internal/v1/ledger/entries")
FRAUD = ("fraud-service", "POST", "/internal/v1/transaction-checks")
NOTICE = ("notification-service", "POST", "/internal/v1/delivery-orders")
CONSENT = ("consent-service", "GET", "/internal/v1/consents/{id}")
ACCOUNT = ("account-service", "GET", "/internal/v1/accounts/{id}")
CARD = ("card-service", "POST", "/v1/cards/authorizations")

# The eight budgets are split across distinct operational owners. No numbered padding routes.
PORTFOLIO = {
    "고객·가입·본인확인": [
        ("customer-service", 85, "customers profiles postal-addresses contact-preferences tax-residencies dependants occupations legal-representatives onboarding-files residency-permits employment-records account-mandates guardianships address-changes household-members customer-tiers risk-declarations"),
        ("identity-service", 55, "identity-applications document-sets verification-sessions proof-of-address submissions liveness-checks id-verifications passport-checks identity-reviews renewal-cases verification-exceptions"),
    ],
    "계좌·거래내역": [
        ("account-service", 120, "accounts current-accounts savings-accounts term-deposits overdrafts standing-instructions account-limits account-aliases joint-holders beneficiaries account-switches maturity-instructions interest-plans cash-sweeps balance-alerts account-blocks linked-accounts dormant-accounts account-closures trust-accounts nominated-accounts signature-cards deposit-renewals interest-elections"),
        ("ledger-service", 70, "ledger-journals posting-batches booking-instructions value-date-adjustments ledger-corrections balance-snapshots account-statements statement-cycles cut-off-schedules subledger-extracts suspense-items journal-reversals posting-exceptions trial-balances"),
    ],
    "이체·결제": [
        ("transfer-service", 130, "transfers payment-orders bulk-transfers scheduled-transfers standing-orders instant-transfers international-transfers remittances payment-drafts payee-checks transfer-limits recalled-transfers returned-transfers payment-approvals fx-quotes transfer-baskets settlement-instructions payment-repairs transfer-fees transfer-windows payment-consents payment-refunds transfer-reviews payment-investigations payment-templates payout-orders"),
        ("notification-service", 40, "delivery-orders notification-preferences delivery-attempts payment-notices statement-notices notification-templates dispatch-batches delivery-exceptions"),
    ],
    "카드·가맹점": [
        ("card-service", 90, "cards card-applications card-limits authorizations card-replacements card-controls card-renewals virtual-cards card-disputes cash-advances installment-plans card-rewards card-reissues card-statements payment-schedules digital-wallets card-freezes chargebacks"),
        ("merchant-service", 60, "merchants merchant-locations terminals acceptance-contracts merchant-rates acquiring-groups terminal-orders merchant-payments scheme-fees chargeback-cases onboarding-reviews merchant-settlements"),
    ],
    "대출": [
        ("lending-service", 140, "loan-applications mortgages auto-loans student-loans revolving-credit credit-lines guarantors collaterals appraisals underwriting-cases credit-decisions repayment-plans disbursements interest-schedules repricing-requests loan-covenants collateral-releases hardship-cases arrears-notices loan-restructures prepayment-quotes refinancing-offers delinquency-cases limit-reviews repayment-holidays writeoff-proposals facility-renewals collection-mandates"),
    ],
    "이상거래·접근 관리": [
        ("fraud-service", 55, "transaction-checks alerts fraud-cases screening-orders watchlists counterparty-checks velocity-rules sanctions-reviews device-checks dispute-investigations case-escalations"),
        ("access-service", 40, "sessions devices access-grants client-credentials challenge-sessions authenticators recovery-requests access-reviews"),
    ],
    "오픈뱅킹·제휴": [
        ("partner-service", 50, "partners partner-applications payment-initiations account-information-requests fund-confirmations callback-subscriptions partner-certificates delegated-agreements partner-entitlements onboarding-requests"),
        ("consent-service", 35, "consents consent-receipts consent-revocations consent-renewals permission-sets account-permissions consent-disputes"),
    ],
    "정산·감사·운영": [
        ("settlement-service", 48, "clearing-batches settlement-runs settlement-accounts netting-orders nostro-reconciliations break-items clearing-cutoffs reconciliation-files exception-queues settlement-confirmations"),
        ("audit-service", 36, "audit-requests control-reviews evidence-packs sample-selections exception-reviews control-attestations retention-schedules supervision-reports"),
    ],
}
DOMAINS = {service: domain for domain, entries in PORTFOLIO.items() for service, _, _ in entries}
# Fictional directory handles within the demo bank.
MAINTAINERS = {
    "customer-service": "hana-yun", "identity-service": "minseo-baek",
    "account-service": "doyun-seo", "ledger-service": "jiho-rim",
    "transfer-service": "yuna-ha", "notification-service": "sora-yu",
    "card-service": "taeo-im", "merchant-service": "nari-do",
    "lending-service": "jisu-ahn", "fraud-service": "ian-kwon",
    "access-service": "dami-no", "partner-service": "rian-oh",
    "consent-service": "eunho-jin", "settlement-service": "seoha-yeon",
    "audit-service": "siu-bae",
}
GOALS = [140, 190, 170, 150, 140, 95, 85, 84]
SPECIAL = (TRANSFER, PARTNER, IDENTITY, LEDGER, FRAUD, NOTICE, CONSENT, ACCOUNT, CARD)
INTERNAL = {"ledger-service", "audit-service", "settlement-service", "notification-service", "fraud-service", "consent-service"}

@dataclass(frozen=True)
class Operation:
    service: str
    method: str
    path: str
    code: bool
    spec: bool
    observed: bool

    @property
    def identity(self):
        return self.service, self.method, self.path

def catalogue():
    result = []
    for domain, entries in PORTFOLIO.items():
        for service, quota, words in entries:
            prefix = "/internal/v1" if service in INTERNAL else "/v1"
            if service == "partner-service":
                prefix = "/open-banking/v1"
            owned = [(m, p) for s, m, p in SPECIAL if s == service]
            special_count = len(owned)
            for resource in words.split():
                base = f"{prefix}/{resource}"
                for method, path in [("GET", base), ("GET", base + "/{id}"), ("POST", base),
                                     ("GET", base + "/{id}/history"), ("GET", base + "/{id}/status")]:
                    if (method, path) not in owned:
                        owned.append((method, path))
            if len(owned) < quota:
                raise ValueError(f"{service} only owns {len(owned)} operations, expected {quota}")
            for i, (method, path) in enumerate(owned[:quota]):
                # A legacy interface known from telemetry, a spec awaiting implementation, and
                # undocumented internal operations exercise the normal Mapper source combinations.
                special = i < special_count
                code = special or i % 31 not in (14, 23)
                spec = (service, method, path) != IDENTITY and (special or i % 31 != 14 and i % 13 != 8)
                observed = special or i % 31 == 14 or i % 31 != 23 and i % 4 != 3
                if not (code or spec or observed):
                    raise ValueError((service, method, path))
                result.append(Operation(service, method, path, code, spec, observed))
    totals = Counter(DOMAINS[row.service] for row in result)
    if [totals[d] for d in PORTFOLIO] != GOALS or len({row.identity for row in result}) != 1054:
        raise ValueError(f"Invalid bank catalogue: {totals}")
    return result
