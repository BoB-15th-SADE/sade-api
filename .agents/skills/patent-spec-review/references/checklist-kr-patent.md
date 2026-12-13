# Korean Patent Specification Audit Checklist & Rubric

Reference checklist for `patent-spec-review` (Steps 2–3).

---

## 1. Enablement Requirement (특허법 제42조 제3항 제1호)

Check whether a person having ordinary skill in the art (PHOSITA / 통상의 기술자) can implement the invention without undue experimentation:

- **Software/AI Algorithmic Concreteness**:
  - Reject abstract phrases such as "AI로 최적화한다", "자동으로 매칭한다", or "조건을 판별한다" without explaining *how*.
  - Verify explicit inputs, data structures/tuples, evaluation rules (e.g., 3-valued logic), intermediate transformations, and outputs.
- **Distributed / Multi-Hop / External Data Interfaces**:
  - When multiple servers, microservices, or external logs are involved, check that inter-node linking keys (e.g., endpoint URLs, routing rules, `Trace ID`, `Request ID`, `Correlation ID`, timestamp/host matching) and storage/collection paths are explicitly described.
- **Edge Cases & Exception Handling**:
  - Verify concrete handling for partial data, mid-collection state mutations, conflicting configuration values, and missing source mappings.

---

## 2. Written Description Support (특허법 제42조 제4항 제1호)

Verify 1:1 traceability from every claim back to `【발명을 실시하기 위한 구체적인 내용】`:

- Every module (`~부`), step (`~단계`), parameter, state value (e.g., `활성`, `비활성`, `판정 보류`), and exception branch in the claims must appear with equivalent meaning in the detailed description.
- Newly added dependent claims (e.g., log correlation, version mismatch fallback, multi-hop propagation) must have dedicated explanatory paragraphs and concrete examples in the specification body.

---

## 3. Clarity, Conciseness & Claim Syntax (특허법 제42조 제4항 제2호, 제42조 제8항, 시행령 제5조)

### 3.1 Antecedent Basis & Terminology Consistency
- Every `"상기 X"` (said X) in a claim must have an explicit, unambiguous `"X"` introduced earlier in the same claim or in an ancestor claim along the dependency path.
- Ensure one-concept-one-term across the title, background, detailed description, reference numerals, claims, abstract, and figures (e.g., do not alternate between `실제 실행 버전` and `실행 빌드 식별값`, or `서버별 활성 상태` and `서버별 호출 가능 여부`).
- Avoid ungrammatical combinations (비문) and set-logic contradictions (e.g., excluding an item for lacking condition C when the parent claim already restricts the set to items satisfying C).

### 3.2 Prohibited / High-Risk Vague Expressions
Flag any occurrence in claims of:
- Unbounded degree/approximations: `약`, `대략`, `충분히`, `적절한`, `효율적인`, `최적의`, `고성능의`, `실질적으로`.
- Open-ended trailing terms in claims: `~ 등`, `~와 같은`, `필요에 따라`, `선택적으로`.
- Unanchored comparatives: `더 빠른`, `더 큰`, `향상된` without specifying the baseline for comparison.
- Functional confusion: assigning output/display actions to a processing component when the specification assigns them to a separate presentation/output component.

### 3.3 KIPO Multiple-Dependency & Hierarchy Rules (특허법 시행령 제5조 제6항)
- **Strict prohibition on conjunctive multi-dependency**: Never write `제2항 및 제8항에 있어서` (must use alternative phrasing such as `제2항 또는 제8항에 있어서`, or restructure a clean single-ancestor hierarchy).
- **No multiple dependent claim citing another multiple dependent claim**: A claim referencing two or more claims (`또는`) cannot be cited by another claim that also references two or more claims.
- **Single introduction of optional modules**: Do not introduce the same optional component (e.g., `결과생성부를 더 포함하는`) independently in two sibling dependent claims; introduce it once in a parent dependent claim and refine it with `상기 결과생성부` in child claims.

---

## 4. Software Patent Eligibility & Scope Strategy (성립성 및 권리범위)

- **Hardware Coupling**: System independent claims should explicitly recite execution on hardware (`하나 이상의 프로세서 및 메모리를 포함하는 컴퓨팅 장치에서 구현되며, 상기 하나 이상의 프로세서에 의해 실행되는 ...`). Method independent claims should recite execution by a computing system/processor (`하나 이상의 프로세서를 포함하는 ... 시스템이 수행하는`).
- **Design-Around Audit**: Inspect independent Claim 1 for non-essential features that competitors could omit to evade infringement. Push secondary or fallback-UI features into dependent claims whenever prior art allows.
- **Category Symmetry**:
  - System independent claim ↔ Method independent claim should mirror core steps/modules 1:1.
  - Include a `컴퓨터 판독 가능한 기록매체에 저장된 컴퓨터 프로그램` (or medium) claim referencing the method claims for cloud/SaaS/container deployment enforcement.

---

## 5. Drawings, Numerals & Abstract Consistency

- **KIPO Line-Art Drawing Standards**: Drawings must use pure black-and-white line art on white backgrounds. Prohibit drop shadows, gray shading fills, decorative gradients, and arbitrary outer page borders around drawings. At actual print scale (within `165mm × 222mm`), ensure text >= `6pt (2mm)`, reference numerals >= `7pt (3mm)`, solid lines >= `0.4mm`, and dashed/lead lines >= `0.2mm`.
- **No Extraneous Unimplemented Visuals**: When referencing external attorney/sample patent drawings, adopt only structural clarity — never import decorative UI charts or components (e.g., donut/ring charts, unrelated LLM report cards) that are not actually part of the disclosed invention.
- **Block Diagrams**: Check for dead-end nodes, missing data arrows required by the claims/body, unintended cyclic dependencies between modules, and unannotated shared database access.
- **Flowcharts**: Step order, diamond decision branches (e.g., `S415`), and labels (`S410`–`S460`) must match the independent/dependent method claims and the detailed description 1:1.
- **Reference Numerals**: Every `(NNN)` in the text must match `【부호의 설명】` and the corresponding drawing.
- **2026.10 KIPO Word Filing Formatting (상용워드 전자출원 안내사항)**:
  - A4 (`210mm × 297mm`), margins: Top `40mm`, Left `25mm`, Bottom `20mm`, Right `20mm`, centered Arabic page numbers in footer.
  - Font: `바탕` `12pt` black (`#000000`), `280%` line spacing (~20 lines/page), `30pt` first-line indent for new body paragraphs (no hanging indents or arbitrary bullets `•`), standard `【실시예 N】` tags.
  - Summary (`【요약】`) <= `400` characters (including spaces); Representative figure (`【대표도】`) formatted as `제 N도`; figure descriptions formatted as `[도 N] ...`.
- **Physical vs. Spec Gap**: If the specification describes modified or newly added figures via text/Mermaid while the actual `.png`/image files have not yet been regenerated, explicitly note this physical gap in Axis 4.

---

## 6. 4-Axis Scoring Anchors (0.0 – 10.0)

| Score Range | Axis 1 (Originality / 25%) | Axis 2 (Claims / 30%) | Axis 3 (Enablement / 25%) | Axis 4 (Coherence & Figures / 20%) |
| :--- | :--- | :--- | :--- | :--- |
| **9.0 – 10.0** | Clear technical gap over prior art; strong non-obvious synergy across mechanisms. | Zero Article 42 defects; clean antecedents & dependencies; tight design-around defense; all 3 categories covered. | Concrete algorithms, data tuples, edge cases, and external interfaces fully enable PHOSITA without guesswork. | Acyclic, 1:1 aligned pipeline across system/method/text/updated visual figures with zero numeral mismatches. |
| **8.0 – 8.9** | Solid differentiation; minor extra claim-charting or prior-art phrasing needed. | Compliant syntax and clean hierarchy; only minor polish or optional scope tuning possible. | Strong implementation detail; minor edge cases or secondary examples could be enriched. | Text, claims, and diagram specifications are fully aligned; visual image files pending regeneration or minor label updates. |
| **7.0 – 7.9** | Good core idea, but distinction vs. cited prior art is implicit or partially under-explained. | Noticeable OA risks: 1–3 antecedent/term mismatches, overly narrow independent claim, or missing SW hardware/program claims. | Core flow is detailed, but secondary subsystems (e.g., multi-hop, log matching, rule evaluation) are abstract. | Noticeable step mismatch between system/method or missing arrows/dead-ends in block diagrams. |
| **< 7.0** | Problem or solution largely overlaps known art without clear technical effect. | Severe Article 42 defects (contradictions, invalid multi-dependencies, missing support). | Abstract functional statements without implementable logic. | Contradictory pipeline, missing numerals, or misaligned figures. |
