---
name: patent-spec-review
description: >-
  Audits Korean patent specifications (특허 명세서 검토, 기재불비 점검, 청구항 분석,
  출원 가능 점수 평가, 명세서 보완 및 재검토) under the Korean Patent Act (Articles 29 and 42)
  and KIPO software/IT examination guidelines. Use whenever the user asks to review,
  score, revise, or re-evaluate a patent specification, claims, or drawings.
---

# Patent Specification Review (`patent-spec-review`)

## Purpose and Scope

Perform a rigorous pre-filing audit of Korean patent specifications based on:
- **Korean Patent Act Article 42(3)(i)** (Enablement / 실시가능요건)
- **Korean Patent Act Article 42(4)(i)** (Written Description Support / 뒷받침 요건)
- **Korean Patent Act Article 42(4)(ii)** (Clarity & Conciseness / 명확성·간결성 요건)
- **Korean Patent Act Article 42(8) & Enforcement Decree Article 5** (Claim Drafting Rules / 청구항 기재방법)
- **Korean Patent Act Article 29** (Novelty & Inventive Step Strategy / 신규성·진보성 및 회피설계 방어)
- **KIPO Software/IT Examination Guidelines** (Hardware-software coupling and algorithmic concreteness)

Consult [references/checklist-kr-patent.md](./references/checklist-kr-patent.md) during Step 2 and Step 3 for detailed legal criteria, prohibited expressions, and scoring anchors.

---

## 5-Step Review Procedure

### Step 1: Structure and Component Mapping
Scan the entire specification and extract:
1. **Metadata & Background**: Title, technical field, problem statements, and cited prior arts (`선행기술문헌`).
2. **Terminology & Reference Numerals**: Build a glossary of core terms and verify `【부호의 설명】` against the body and drawings.
3. **Claim Hierarchy Tree**: Map all independent claims (system, method, computer program/recording medium) and dependent claim chains, noting every antecedent (`상기 ~`) reference.
4. **Pipeline & Drawings**: Trace the end-to-end data/control flow across the detailed description, abstract, and all figures (including attached images or Mermaid specs).

### Step 2: 4-Axis Deep Audit
Evaluate the specification against the detailed criteria in [references/checklist-kr-patent.md](./references/checklist-kr-patent.md):

1. **Axis 1 — Technical Originality & Inventive Step Potential (Weight: 25%)**
   - Problem-solution causality vs. cited prior arts.
   - Non-obvious technical combinations (e.g., edge-case handling, timing/consistency guarantees, asymmetric safety logic).
2. **Axis 2 — Claim Completeness, Clarity & Scope Strategy (Weight: 30%)**
   - Formal compliance: antecedent basis (`상기 ~`), terminology unification, absence of vague terms or logical contradictions, KIPO multiple-dependency restrictions (no `및`-joined citations, no multiple dependent claim citing another multiple dependent claim).
   - Scope balance: check independent claims for excessive limitations (design-around vulnerabilities) vs. overbreadth, hardware/processor coupling for SW inventions, and symmetry across system/method/medium claims.
3. **Axis 3 — Enablement & Written Description Support (Weight: 25%)**
   - Concrete algorithms, data structures, branching/evaluation rules, multi-hop/inter-module interfaces, and log/external data matching criteria.
   - Verify 1:1 textual support in `【발명을 실시하기 위한 구체적인 내용】` for every claim element and limitation.
4. **Axis 4 — Logical Flow & Cross-Artifact Consistency (Weight: 20%)**
   - Acyclic/consistent pipeline across system claims, method claims, detailed description, block diagrams, and flowcharts.
   - Complete consistency of reference numerals, figure labels, and actual figure images (flag unrendered or outdated visual diagrams).

### Step 3: Quantitative Scoring (10-Point Scale)
Score each of the 4 axes on a 0.0–10.0 scale using the scoring anchors in [references/checklist-kr-patent.md](./references/checklist-kr-patent.md), then compute the weighted total:

$$\text{Total Score} = 0.25 \times S_{\text{Axis1}} + 0.30 \times S_{\text{Axis2}} + 0.25 \times S_{\text{Axis3}} + 0.20 \times S_{\text{Axis4}}$$

Round to one decimal place and classify readiness:
- **9.0 – 10.0**: Ready for filing (minor proofreading only).
- **8.0 – 8.9**: Strong draft; address minor/targeted polish or physical figure updates before filing.
- **7.0 – 7.9**: High OA risk (Article 42 clarity/support or structural mismatch); substantive revision required before filing.
- **Below 7.0**: Major restructuring needed across claims, enablement, and logic.

### Step 4: Standard Report Structure
Present findings using this exact 5-section structure:
1. **종합 평가 및 출원 가능 점수** (Overall score `/ 10`, executive summary, and 4-axis breakdown table).
2. **잘된 점** (Concrete technical and drafting strengths).
3. **논리적 흐름 검토** (End-to-end pipeline coherence, system-method alignment, drawing-text alignment, and claim tree integrity).
4. **수정 사항** grouped strictly by priority:
   - `[필수 수정]` (Direct Article 42 / OA risks)
   - `[중요 수정]` (Claim scope / design-around / enablement depth)
   - `[권장 개선]` (Prior-art differentiation / drawing polish)
5. **출원 전 수정 우선순위 체크리스트** (Actionable ordered checklist).

### Step 5: Revision & Objective Re-Review Loop
When requested to revise and re-review a specification:
1. Produce the full revised specification addressing every `[필수]` and `[중요]` issue (plus applicable `[권장]` items) while preserving all original technical strengths and maintaining documentation integrity.
2. Re-run **Steps 1 through 4** from scratch on the revised specification using the exact same rubric.
3. Explicitly verify:
   - Before/After score table per axis and overall.
   - Resolution verification matrix for every prior issue.
   - **Zero artificial inflation**: Never award a formal 10/10. Honestly deduct and report any remaining physical or external gaps (e.g., PNG figures not yet redrawn to match revised diagram specs, full-text prior-art claim charting not yet performed, trade-secret disclosure balance).
