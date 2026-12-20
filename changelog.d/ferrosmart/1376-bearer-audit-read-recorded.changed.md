- `GET {issuer}/audit` records each read as DICOM Audit Log Used before it
  answers, naming the reading client and the filters it asked for, as the
  admin reads of the audit trail do; a read whose record cannot be kept
  answers `500` and no record (#1376).
