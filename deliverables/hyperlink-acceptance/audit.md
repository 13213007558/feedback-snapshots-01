# Hyperlink export acceptance audit

## compliant-auto

- Status: **PASS**
- File: `/Users/apple/Documents/用户反馈项目/batches/feedback-20261123-backend-security-280-7558/prepared/FB-20261123-SEC7558-060/workspace/deliverables/hyperlink-acceptance/hyperlink-compliant-auto.xlsx`
- Relationship records: 0

## compliant-explicit

- Status: **PASS**
- File: `/Users/apple/Documents/用户反馈项目/batches/feedback-20261123-backend-security-280-7558/prepared/FB-20261123-SEC7558-060/workspace/deliverables/hyperlink-acceptance/hyperlink-compliant-explicit.xlsx`
- Relationship records: 0

## compliant-urlobject

- Status: **PASS**
- File: `/Users/apple/Documents/用户反馈项目/batches/feedback-20261123-backend-security-280-7558/prepared/FB-20261123-SEC7558-060/workspace/deliverables/hyperlink-acceptance/hyperlink-compliant-urlobject.xlsx`
- Relationship records: 0

## naive-auto

- Status: **EXPECTED-VIOLATIONS**
- File: `/Users/apple/Documents/用户反馈项目/batches/feedback-20261123-backend-security-280-7558/prepared/FB-20261123-SEC7558-060/workspace/deliverables/hyperlink-acceptance/hyperlink-naive-auto.xlsx`
- Relationship records: 9
- `rId1` -> `https://example.invalid/report` (External)
- `rId2` -> `http://example.invalid/report` (External)
- `rId3` -> `ftp://example.invalid/report` (External)
- `rId4` -> `ftps://example.invalid/report` (External)
- `rId5` -> `mailto:ops@example.invalid` (External)
- `rId6` -> `tmp\export.xlsx` (External)
- `rId7` -> `file:///C:\tmp\export.xlsx` (External)
- `rId8` -> `https://example.invalid/page` (External)
- `rId9` -> `https://example.invalid/looks-like-a-url` (External)
- Detected:
  - B4: out-of-scope relationship -> {'target': 'https://example.invalid/report', 'mode': 'External'}
  - B5: out-of-scope relationship -> {'target': 'http://example.invalid/report', 'mode': 'External'}
  - B6: out-of-scope relationship -> {'target': 'ftp://example.invalid/report', 'mode': 'External'}
  - B7: out-of-scope relationship -> {'target': 'ftps://example.invalid/report', 'mode': 'External'}
  - B8: out-of-scope relationship -> {'target': 'mailto:ops@example.invalid', 'mode': 'External'}
  - B9: out-of-scope relationship -> {'target': 'tmp\\export.xlsx', 'mode': 'External'}
  - B10: out-of-scope relationship -> {'target': 'file:///C:\\tmp\\export.xlsx', 'mode': 'External'}
  - B11: out-of-scope relationship -> {'target': 'https://example.invalid/page', 'mode': 'External'}
  - B17: plain field unexpectedly linked
  - B17: unexpected hyperlink

## switch-regression

- Status: **EXPECTED-VIOLATIONS**
- File: `/Users/apple/Documents/用户反馈项目/batches/feedback-20261123-backend-security-280-7558/prepared/FB-20261123-SEC7558-060/workspace/deliverables/hyperlink-acceptance/hyperlink-switch-regression.xlsx`
- Relationship records: 8
- `rId1` -> `https://example.invalid/report` (External)
- `rId2` -> `http://example.invalid/report` (External)
- `rId3` -> `ftp://example.invalid/report` (External)
- `rId4` -> `ftps://example.invalid/report` (External)
- `rId5` -> `mailto:ops@example.invalid` (External)
- `rId6` -> `tmp\export.xlsx` (External)
- `rId7` -> `file:///C:\tmp\export.xlsx` (External)
- `rId8` -> `https://example.invalid/page` (External)
- Detected:
  - B4: out-of-scope relationship -> {'target': 'https://example.invalid/report', 'mode': 'External'}
  - B5: out-of-scope relationship -> {'target': 'http://example.invalid/report', 'mode': 'External'}
  - B6: out-of-scope relationship -> {'target': 'ftp://example.invalid/report', 'mode': 'External'}
  - B7: out-of-scope relationship -> {'target': 'ftps://example.invalid/report', 'mode': 'External'}
  - B8: out-of-scope relationship -> {'target': 'mailto:ops@example.invalid', 'mode': 'External'}
  - B9: out-of-scope relationship -> {'target': 'tmp\\export.xlsx', 'mode': 'External'}
  - B10: out-of-scope relationship -> {'target': 'file:///C:\\tmp\\export.xlsx', 'mode': 'External'}
  - B11: out-of-scope relationship -> {'target': 'https://example.invalid/page', 'mode': 'External'}

