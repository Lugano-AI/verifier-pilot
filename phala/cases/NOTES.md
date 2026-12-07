# Derived case inputs

Each file is the genuine report from `evidence/` with one change.

## phala (genuine: `evidence/phala-aci.json`, host inference.phala.com)

- `phala.altered.keyset_tls_spki.json` (sha256 `5374d38f5d2078c4…`): workload_keyset.tls_public_keys[domain=inference.phala.com].spki_sha256 last hex char 7->6. Restated digest and report_data left as served.
- `phala.altered.keyset_not_after.json` (sha256 `c106341176eca4d9…`): workload_keyset.not_after 1796345432 -> 1827881432 (+365 days).
- `phala.altered.app_compose_byte.json` (sha256 `64bfe2de41fdd5af…`): evidence.app_compose character 18 'P'->'Q' (first letter of PRIVATE_AI_GATEWAY_ADMIN_TOKEN). Event log unchanged.
- `phala.altered.app_compose_and_event_payload.json` (sha256 `f53f6e93b30e1989…`): app_compose changed as in altered.app_compose_byte, and the compose-hash event's event_payload set to sha256(new app_compose)=3080da081ec41881…; that event's digest field left as served (a37ae9eb72594d83…).
- `phala.altered.event_log_imr3_digest.json` (sha256 `9f3793c9d03822c9…`): event_log: digest of the imr=3 compose-hash event, last hex char b->a.
- `phala.altered.event_log_imr0_digest.json` (sha256 `4ff638630a7fa594…`): event_log: digest of the first imr=0 event (event_type 2147483659), last hex char 6->7.
- `phala.altered.quote_mrtd_byte.json` (sha256 `7c51172d41b342f4…`): evidence.quote byte 184 (TD report mr_td, first byte) low bit flipped.
- `phala.altered.quote_rtmr3_byte.json` (sha256 `2e1812b5432fe772…`): evidence.quote byte 520 (TD report rt_mr3, first byte) low bit flipped.
- `phala.altered.quote_signature_byte.json` (sha256 `c63617e249ce32f2…`): evidence.quote byte 636 (quote ECDSA signature, first byte) low bit flipped.
- `phala.altered.report_data.json` (sha256 `a917ab428eaecdab…`): attestation.report_data last hex char flipped (quote unchanged).
- `phala.altered.downstream_tls_binding.json` (sha256 `c2c6bebd0dc4610f…`): evidence.downstream_tls_binding.spki_sha256 last hex char 7->6 (domain inference.phala.com).
- `phala.altered.vm_config_os_image_hash.json` (sha256 `f02271384efa8150…`): evidence.vm_config os_image_hash last hex char 3->2.
- `phala.altered.source_provenance_commit.json` (sha256 `c7de68de62c742b1…`): attestation.source_provenance.repo_commit last hex char 9->8.

## redpill (genuine: `evidence/redpill-aci.json`, host tee.redpill.ai)

- `redpill.altered.keyset_tls_spki.json` (sha256 `31ed52f19ccd9c77…`): workload_keyset.tls_public_keys[domain=tee.redpill.ai].spki_sha256 last hex char e->f. Restated digest and report_data left as served.
- `redpill.altered.keyset_not_after.json` (sha256 `187fef899210a5e3…`): workload_keyset.not_after 1796345432 -> 1827881432 (+365 days).
- `redpill.altered.app_compose_byte.json` (sha256 `dd7f20fc12da102c…`): evidence.app_compose character 18 'P'->'Q' (first letter of PRIVATE_AI_GATEWAY_ADMIN_TOKEN). Event log unchanged.
- `redpill.altered.app_compose_and_event_payload.json` (sha256 `9776cd7583f563b8…`): app_compose changed as in altered.app_compose_byte, and the compose-hash event's event_payload set to sha256(new app_compose)=3080da081ec41881…; that event's digest field left as served (a37ae9eb72594d83…).
- `redpill.altered.event_log_imr3_digest.json` (sha256 `028fe5a1e5aa18c5…`): event_log: digest of the imr=3 compose-hash event, last hex char b->a.
- `redpill.altered.event_log_imr0_digest.json` (sha256 `61e5cc5edcc0989a…`): event_log: digest of the first imr=0 event (event_type 2147483659), last hex char 6->7.
- `redpill.altered.quote_mrtd_byte.json` (sha256 `8332e38e95411914…`): evidence.quote byte 184 (TD report mr_td, first byte) low bit flipped.
- `redpill.altered.quote_rtmr3_byte.json` (sha256 `fc270ac87deb3ddb…`): evidence.quote byte 520 (TD report rt_mr3, first byte) low bit flipped.
- `redpill.altered.quote_signature_byte.json` (sha256 `8871a9664c782af0…`): evidence.quote byte 636 (quote ECDSA signature, first byte) low bit flipped.
- `redpill.altered.report_data.json` (sha256 `489e8f4e002366b5…`): attestation.report_data last hex char flipped (quote unchanged).
- `redpill.altered.downstream_tls_binding.json` (sha256 `d32c52cafc47830e…`): evidence.downstream_tls_binding.spki_sha256 last hex char e->f (domain tee.redpill.ai).
- `redpill.altered.vm_config_os_image_hash.json` (sha256 `0c194e61e7478ed3…`): evidence.vm_config os_image_hash last hex char 3->2.
- `redpill.altered.source_provenance_commit.json` (sha256 `615ad70f26b54707…`): attestation.source_provenance.repo_commit last hex char 9->8.

## Cases with no derived file

- `baseline`: the genuine file, the nonce from `evidence/nonce.txt`, the real clock.
- `stale:keyset_not_after_passed`: the genuine file with the clock set to `not_after` (verdict: `options.now`; send: `Date.now` faked).
- `stale:tcb_status=*`: the genuine file; the TCB status string that dcap-qvl returns is rewritten in the harness (see `harness/lib.mjs`).
- `replayed:wrong_nonce`: the genuine file checked against a different nonce (verdict: the other host's nonce; send: the client's own fresh random nonce).
- `stale:dcap_sample_tdx_quote_outdated`: `dcap-qvl/sample/tdx_quote_outdated` and its shipped collateral, unchanged.
