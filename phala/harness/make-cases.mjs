// Build the derived case inputs from the genuine reports. Each file changes one
// thing; cases/NOTES.md says which bytes changed. Nothing here touches the network.
import { createHash } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { CASES, HOSTS, flipHex, flipHexByte, genuine, sha256 } from './lib.mjs';

mkdirSync(CASES, { recursive: true });
const notes = ['# Derived case inputs', '', 'Each file is the genuine report from `evidence/` with one change.', ''];

// TDX v4 quote layout (bytes): 48 header, then TDReport10. mr_td at 184,
// rt_mr3 at 520, report_data at 568..632, sig_data_len at 632, ECDSA sig at 636.
const QUOTE_MRTD = 184;
const QUOTE_RTMR3 = 520;
const QUOTE_SIG = 636;

function write(hostKey, variant, report, note) {
  const file = join(CASES, `${hostKey}.${variant}.json`);
  const text = JSON.stringify(report);
  writeFileSync(file, text);
  notes.push(`- \`${hostKey}.${variant}.json\` (sha256 \`${sha256(text).slice(0, 16)}…\`): ${note}`);
  return file;
}

function replaceOnce(haystack, needle, replacement, what) {
  const first = haystack.indexOf(needle);
  if (first < 0 || haystack.indexOf(needle, first + 1) >= 0) {
    throw new Error(`${what}: expected exactly one occurrence`);
  }
  return haystack.slice(0, first) + replacement + haystack.slice(first + needle.length);
}

for (const hostKey of Object.keys(HOSTS)) {
  const g = genuine(hostKey);
  const base = () => structuredClone(g.report);
  notes.push(`## ${hostKey} (genuine: \`evidence/${g.file}\`, host ${g.host})`, '');

  // keyset field: the attested TLS SPKI for this host
  {
    const r = base();
    const entry = r.attestation.workload_keyset.tls_public_keys.find((k) => k.domain === g.host);
    const before = entry.spki_sha256;
    entry.spki_sha256 = flipHex(before, 63);
    write(hostKey, 'altered.keyset_tls_spki', r,
      `workload_keyset.tls_public_keys[domain=${g.host}].spki_sha256 last hex char ${before.at(-1)}->${entry.spki_sha256.at(-1)}. Restated digest and report_data left as served.`);
  }
  // keyset field: extend not_after by one year (an "extend my own validity" edit)
  {
    const r = base();
    const before = r.attestation.workload_keyset.not_after;
    r.attestation.workload_keyset.not_after = before + 365 * 86400;
    write(hostKey, 'altered.keyset_not_after', r,
      `workload_keyset.not_after ${before} -> ${before + 365 * 86400} (+365 days).`);
  }
  // app_compose: one byte
  const ev = g.report.attestation.evidence;
  const marker = 'PRIVATE_AI_GATEWAY_ADMIN_TOKEN';
  const at = ev.app_compose.indexOf(marker);
  const forgedCompose = ev.app_compose.slice(0, at) + 'Q' + ev.app_compose.slice(at + 1);
  {
    const r = base();
    r.attestation.evidence.app_compose = forgedCompose;
    write(hostKey, 'altered.app_compose_byte', r,
      `evidence.app_compose character ${at} 'P'->'Q' (first letter of ${marker}). Event log unchanged.`);
  }
  // app_compose plus a consistent compose-hash event payload; event digest unchanged
  const events = JSON.parse(ev.event_log);
  const composeEvent = events.find((e) => e.imr === 3 && e.event === 'compose-hash');
  const forgedHash = createHash('sha256').update(forgedCompose).digest('hex');
  {
    const r = base();
    r.attestation.evidence.app_compose = forgedCompose;
    r.attestation.evidence.event_log = replaceOnce(
      ev.event_log,
      `"event_payload":"${composeEvent.event_payload}"`,
      `"event_payload":"${forgedHash}"`,
      'compose-hash payload',
    );
    write(hostKey, 'altered.app_compose_and_event_payload', r,
      `app_compose changed as in altered.app_compose_byte, and the compose-hash event's event_payload set to sha256(new app_compose)=${forgedHash.slice(0, 16)}…; that event's digest field left as served (${composeEvent.digest.slice(0, 16)}…).`);
  }
  // event log entry: an RTMR3 digest
  {
    const r = base();
    const flipped = flipHex(composeEvent.digest, 95);
    r.attestation.evidence.event_log = replaceOnce(ev.event_log, composeEvent.digest, flipped, 'imr3 digest');
    write(hostKey, 'altered.event_log_imr3_digest', r,
      `event_log: digest of the imr=3 compose-hash event, last hex char ${composeEvent.digest.at(-1)}->${flipped.at(-1)}.`);
  }
  // event log entry: an RTMR0 digest
  {
    const r = base();
    const e0 = events.find((e) => e.imr === 0);
    const flipped = flipHex(e0.digest, 95);
    r.attestation.evidence.event_log = replaceOnce(ev.event_log, e0.digest, flipped, 'imr0 digest');
    write(hostKey, 'altered.event_log_imr0_digest', r,
      `event_log: digest of the first imr=0 event (event_type ${e0.event_type}), last hex char ${e0.digest.at(-1)}->${flipped.at(-1)}.`);
  }
  // quote bytes
  for (const [name, off, what] of [
    ['quote_mrtd_byte', QUOTE_MRTD, 'TD report mr_td, first byte'],
    ['quote_rtmr3_byte', QUOTE_RTMR3, 'TD report rt_mr3, first byte'],
    ['quote_signature_byte', QUOTE_SIG, 'quote ECDSA signature, first byte'],
  ]) {
    const r = base();
    r.attestation.evidence.quote = flipHexByte(ev.quote, off);
    write(hostKey, `altered.${name}`, r, `evidence.quote byte ${off} (${what}) low bit flipped.`);
  }
  // report_data restated in the report
  {
    const r = base();
    r.attestation.report_data = flipHex(r.attestation.report_data, 63);
    write(hostKey, 'altered.report_data', r, 'attestation.report_data last hex char flipped (quote unchanged).');
  }
  // downstream_tls_binding
  {
    const r = base();
    const b = r.attestation.evidence.downstream_tls_binding;
    const before = b.spki_sha256;
    b.spki_sha256 = flipHex(before, 63);
    write(hostKey, 'altered.downstream_tls_binding', r,
      `evidence.downstream_tls_binding.spki_sha256 last hex char ${before.at(-1)}->${b.spki_sha256.at(-1)} (domain ${b.domain}).`);
  }
  // vm_config os_image_hash (the dev-vs-prod OS image question)
  {
    const r = base();
    const vm = JSON.parse(ev.vm_config);
    const flipped = flipHex(vm.os_image_hash, 63);
    r.attestation.evidence.vm_config = replaceOnce(ev.vm_config, vm.os_image_hash, flipped, 'os_image_hash');
    write(hostKey, 'altered.vm_config_os_image_hash', r,
      `evidence.vm_config os_image_hash last hex char ${vm.os_image_hash.at(-1)}->${flipped.at(-1)}.`);
  }
  // source_provenance
  {
    const r = base();
    const before = r.attestation.source_provenance.repo_commit;
    r.attestation.source_provenance.repo_commit = flipHex(before, 39);
    write(hostKey, 'altered.source_provenance_commit', r,
      `attestation.source_provenance.repo_commit last hex char ${before.at(-1)}->${r.attestation.source_provenance.repo_commit.at(-1)}.`);
  }
  notes.push('');
}

notes.push(
  '## Cases with no derived file',
  '',
  '- `baseline`: the genuine file, the nonce from `evidence/nonce.txt`, the real clock.',
  '- `stale:keyset_not_after_passed`: the genuine file with the clock set to `not_after` (verdict: `options.now`; send: `Date.now` faked).',
  '- `stale:tcb_status=*`: the genuine file; the TCB status string that dcap-qvl returns is rewritten in the harness (see `harness/lib.mjs`).',
  '- `replayed:wrong_nonce`: the genuine file checked against a different nonce (verdict: the other host\'s nonce; send: the client\'s own fresh random nonce).',
  '- `stale:dcap_sample_tdx_quote_outdated`: `dcap-qvl/sample/tdx_quote_outdated` and its shipped collateral, unchanged.',
);
writeFileSync(join(CASES, 'NOTES.md'), notes.join('\n') + '\n');
console.log(notes.join('\n'));
