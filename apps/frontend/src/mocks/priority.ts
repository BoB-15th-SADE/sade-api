import type { ApiPriority } from '../api/types';

// Frozen legacy response example; mock fixtures do not calculate grades.
export const LEGACY_PRIORITY: ApiPriority = {
  "grade": null,
  "status": "unassessed",
  "provisional": false,
  "rule_version": null,
  "evidence_version": null,
  "matched_rules": [],
  "signals": {
    "S": null,
    "E": null,
    "H": null,
    "U": null,
    "M": null,
    "O": null,
    "D": null
  },
  "context": {
    "public_access": null,
    "anonymous_allowed": null,
    "W": null,
    "T": null,
    "F": null
  },
  "quality": {
    "status": "unknown",
    "code_spec_comparison": "unknown",
    "sources": {
      "code": "unknown",
      "spec": "unknown",
      "log": "unknown"
    },
    "input_refs": [],
    "settings_version": null,
    "log_window": {
      "from": null,
      "to": null
    },
    "classifier_versions": []
  },
  "reference": {
    "calls": null,
    "first_found_at": null,
    "last_called_at": null
  },
  "missing_inputs": [
    "legacy_priority_missing"
  ],
  "reasons": [
    {
      "code": "LEGACY_PRIORITY_MISSING",
      "signals": [],
      "evidence_ids": []
    }
  ],
  "evidence": []
};
