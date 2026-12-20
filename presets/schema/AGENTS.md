# AGENTS.md — `snapd-core/presets/schema`

## 1. Folder Purpose
Contains the JSON Schema (`snapd-preset-v1.schema.json`) providing editor autocomplete and structural validation for contributors authoring `snapd.cloud/v1` `BankPreset` YAML files.

## 2. Schema Maintenance Standards
- Keep required metadata fields (`bankName`, `slug`, `paymentMethod`, `version`, `description`, `status`, `lastChanged`, `latestChanges`, `source`, `topology`) and enum values 100% synchronized with `internal/preset/validate.go`.

## 3. Test-Driven Development (TDD)
- Whenever adding or tightening a schema constraint, write a failing validation test in `internal/preset/preset_test.go` first (`Red → Green → Refactor`), update `validate.go`, and mirror the rule in `snapd-preset-v1.schema.json`.
