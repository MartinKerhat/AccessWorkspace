import type { AdminConfig } from "../types";

type Props = {
  adminConfig: AdminConfig | null;
  rdpSigningEnabled: boolean;
  onRdpSigningEnabledChange: (checked: boolean) => void;
  busy: boolean;
  onSave: () => void;
  onGenerateTestCertificate: () => void;
  onReplaceCertificate: () => void;
};

export function ConnectionsAdminSection({
  adminConfig,
  rdpSigningEnabled,
  onRdpSigningEnabledChange,
  busy,
  onSave,
  onGenerateTestCertificate,
  onReplaceCertificate
}: Props) {
  const signing = adminConfig?.rdpSigning;
  const configured = signing?.certificateConfigured ?? false;
  return (
    <div className="admin-grid">
      <section className="panel">
        <div className="panel-header">
          <div>
            <p className="eyebrow">RDP publisher</p>
            <h2>Signed RDP profile trust</h2>
          </div>
          <span className="muted">{adminConfig?.rdpSigning.certificateConfigured ? "Certificate ready" : "No certificate"}</span>
        </div>
        <p className="section-copy">
          Windows warns about an unknown publisher when it opens an RDP file that is not signed. With signing on, the workspace signs the profile of every RDP connection with its own certificate, and the launcher asks each Windows machine once to trust that publisher. The signing key stays on the server.
        </p>
        <div className="form-grid">
          <label className="checkbox wide">
            <input
              type="checkbox"
              checked={rdpSigningEnabled}
              onChange={(event) => onRdpSigningEnabledChange(event.target.checked)}
            />
            <span>Enable signed RDP profiles for launcher handoff</span>
          </label>
        </div>
        <dl className="detail-grid compact-detail-grid">
          <div>
            <dt>Status</dt>
            <dd>{adminConfig?.rdpSigning.enabled ? "enabled" : "disabled"}</dd>
          </div>
          <div>
            <dt>Certificate</dt>
            <dd>{adminConfig?.rdpSigning.certificateConfigured ? "configured" : "not generated"}</dd>
          </div>
          <div>
            <dt>Subject</dt>
            <dd>{adminConfig?.rdpSigning.subject || "not set"}</dd>
          </div>
          <div>
            <dt>Thumbprint</dt>
            <dd>{adminConfig?.rdpSigning.thumbprintSha256 || "not set"}</dd>
          </div>
          <div>
            <dt>Generated</dt>
            <dd>{adminConfig?.rdpSigning.generatedAt ? new Date(adminConfig.rdpSigning.generatedAt).toLocaleString() : "never"}</dd>
          </div>
          <div>
            <dt>Valid until</dt>
            <dd>{signing?.validUntil ? new Date(signing.validUntil).toLocaleDateString() : "not set"}</dd>
          </div>
          <div>
            <dt>Signing key</dt>
            <dd>{!configured ? "not set" : signing?.keyStaysOnServer ? "stays on the server" : "was sent to launchers"}</dd>
          </div>
        </dl>
        {configured && !signing?.keyStaysOnServer ? (
          <p className="section-copy">
            This certificate dates from when launchers signed the profiles themselves, so its key was sent to them. The workspace now signs with it on the server. To retire the key, make a new signing certificate: each Windows machine then asks once for administrator approval to trust the new publisher.
          </p>
        ) : null}
        <div className="action-row">
          <button className="button primary" disabled={busy} onClick={onSave}>
            Save RDP signing settings
          </button>
          {configured ? (
            <button className="button ghost" disabled={busy} onClick={onReplaceCertificate}>
              New signing certificate
            </button>
          ) : (
            <button className="button ghost" disabled={busy} onClick={onGenerateTestCertificate}>
              Generate certificate
            </button>
          )}
        </div>
      </section>
    </div>
  );
}
