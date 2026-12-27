"use client";

import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { analyzeMessage, saveLatest, scanImage } from "../../lib/api";
import {
  AnalysisInProgress,
  ConsoleHeader,
  SplitText,
  SpotlightCard,
  StatusPill,
} from "../../components/analysis/AnalysisUI";
import { SiteFooter } from "../../components/SiteFooter";
import { ReadingProgress } from "../../components/MotionPrimitives";
import { Upload, Image as ImageIcon, FileText } from "lucide-react";

const MAX_INPUT_LENGTH = 10000;

const SAMPLES = [
  {
    label: "Bank Fraud",
    text: "Urgent: your bank noticed suspicious activity. Verify immediately at http://paypal-secure-login.xyz or your account will be suspended.",
  },
  {
    label: "Prize Scam",
    text: "Congratulations! You won $5000. Claim your reward now and send a small processing fee by gift card to release the payout.",
  },
  {
    label: "Wallet Drain",
    text: "Exclusive airdrop for early users. Connect your wallet now and verify your seed phrase to unlock the reward before the countdown ends.",
  },
];

export default function AnalyzePage() {
  const [message, setMessage] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [consent, setConsent] = useState(false);
  const [imageFile, setImageFile] = useState<File | null>(null);

  const router = useRouter();
  const charCount = message.length;
  const overLimit = charCount > MAX_INPUT_LENGTH;
  const canSubmit = Boolean(message.trim()) && !overLimit && !loading;

  const handleSubmit = async () => {
    setError(null);
    if (!message.trim() && !imageFile) {
      setError("Paste a message/URL or upload an image first.");
      return;
    }
    if (message.trim() && overLimit) {
      setError(`Max ${MAX_INPUT_LENGTH.toLocaleString()} characters.`);
      return;
    }
    setLoading(true);
    try {
      let result;
      if (imageFile) {
        result = await scanImage(imageFile, consent);
      } else {
        result = await analyzeMessage(message.trim(), consent);
      }
      saveLatest(result, consent);
      router.push("/results");
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="analysis-page">
      <ReadingProgress />
      <ConsoleHeader active="analyze" />

      <div className="analysis-shell">
        <section className="analysis-hero">
          <div>
            <p className="section-kicker">Scanner</p>
            <h1 className="analysis-title">
              <SplitText text="Paste it." />{" "}
              <span className="font-serif font-normal italic text-accent">
                Scan it.
              </span>
            </h1>
            <p className="analysis-copy">
              Messages, emails, or links &mdash; up to 10,000 characters.
            </p>
          </div>

          <div className="analysis-hero-aside">
            <p className="analysis-panel-eyebrow">Pipeline</p>
            <div className="analysis-coverage">
              <div>
                <span>01</span>
                <strong>Language</strong>
                <p>Pressure &amp; impersonation</p>
              </div>
              <div>
                <span>02</span>
                <strong>Links</strong>
                <p>Clones, age &amp; live feeds</p>
              </div>
              <div>
                <span>03</span>
                <strong>Casefile</strong>
                <p>Score, proof &amp; next move</p>
              </div>
            </div>
          </div>
        </section>

        <section className="analysis-workspace">
          <SpotlightCard accent="rose" className="analysis-intake">
            <div className="analysis-workspace-header">
              <div>
                <p className="analysis-panel-eyebrow">Input</p>
                <h2 className="analysis-panel-title">Suspicious artifact</h2>
              </div>
              <StatusPill label={loading ? "Scanning" : "Ready"} tone={loading ? "amber" : "emerald"} />
            </div>

            <div className="analysis-samples">
              <div className="analysis-sample-list" role="group" aria-label="Sample threat templates">
                {SAMPLES.map((sample) => (
                  <button
                    key={sample.label}
                    type="button"
                    className={`analysis-chip ${message === sample.text ? "is-active" : ""}`}
                    aria-label={`Load sample: ${sample.label}`}
                    aria-pressed={message === sample.text}
                    onClick={() => {
                      setMessage(sample.text);
                      setError(null);
                    }}
                    disabled={loading}
                  >
                    {sample.label}
                  </button>
                ))}
              </div>
            </div>

            <div className={`analysis-input-shell ${overLimit ? "is-over" : ""}`}>
              <textarea
                className="analysis-textarea"
                placeholder="Paste SMS, email, or suspicious URL..."
                aria-label="Suspicious content input"
                value={message}
                maxLength={MAX_INPUT_LENGTH}
                onChange={(event) => setMessage(event.target.value)}
                disabled={loading}
              />
              <div className="analysis-input-footer">
                <span>
                  {charCount.toLocaleString()} / {MAX_INPUT_LENGTH.toLocaleString()}
                </span>
                <span>{overLimit ? "Limit exceeded" : "Auto-detected type"}</span>
              </div>
            </div>

            {imageFile ? (
              <div className="analysis-image-chip">
                <ImageIcon className="w-4 h-4" />
                <span>{imageFile.name}</span>
                <button
                  type="button"
                  onClick={() => setImageFile(null)}
                  className="text-inkmuted hover:text-accent"
                  aria-label="Remove image"
                >
                  ×
                </button>
              </div>
            ) : null}

            <div className="analysis-image-upload">
              <label className="analysis-upload-btn">
                <Upload className="w-4 h-4 mr-2" />
                Upload screenshot / receipt / QR
                <input
                  type="file"
                  accept="image/*"
                  onChange={(event) => {
                    const file = event.target.files?.[0];
                    if (file) setImageFile(file);
                  }}
                  className="sr-only"
                  disabled={loading}
                />
              </label>
              <p className="analysis-upload-hint">
                OCR + QR decode — extracts text from images before scanning.
              </p>
            </div>

            {error ? (
              <p className="analysis-alert" role="alert">
                {error}
              </p>
            ) : null}

            <div className="analysis-actions">
              <button
                type="button"
                className="cta-primary btn-shutter"
                aria-label="Generate threat casefile"
                onClick={handleSubmit}
                disabled={!canSubmit}
              >
                {loading ? (
                  <>
                    <span className="analysis-button-spinner" aria-hidden="true" />
                    Scanning
                  </>
                ) : (
                  <>
                    Analyze <span aria-hidden="true">&rarr;</span>
                  </>
                )}
              </button>
              <button
                type="button"
                className="cta-secondary"
                aria-label="Clear input"
                onClick={() => {
                  setMessage("");
                  setError(null);
                }}
                disabled={loading || !message}
              >
                Clear
              </button>
            </div>

            <label className="analysis-consent">
              <input
                type="checkbox"
                checked={consent}
                onChange={(event) => setConsent(event.target.checked)}
                className="analysis-checkbox"
                disabled={loading}
              />
              <span>
                Save scan for history &amp; clusters
                <small>Off = text is not kept in scan history.</small>
              </span>
            </label>
          </SpotlightCard>

          <div className="analysis-side-stack">
            {loading ? (
              <SpotlightCard accent="amber" className="analysis-side-card">
                <AnalysisInProgress
                  title="Inspecting artifact"
                  message="Scoring signals and checking live threat feeds."
                />
              </SpotlightCard>
            ) : (
              <SpotlightCard accent="cyan" className="analysis-side-card">
                <p className="analysis-panel-eyebrow">Output</p>
                <div className="analysis-output-list">
                  <div className="analysis-output-row analysis-accent-rose">
                    <span className="analysis-output-mark" aria-hidden="true" />
                    <div>
                      <strong>Threat casefile</strong>
                      <p>Archetype, stage &amp; next move.</p>
                    </div>
                  </div>
                  <div className="analysis-output-row analysis-accent-cyan">
                    <span className="analysis-output-mark" aria-hidden="true" />
                    <div>
                      <strong>Pressure map</strong>
                      <p>Fear, urgency, authority &amp; greed.</p>
                    </div>
                  </div>
                  <div className="analysis-output-row analysis-accent-emerald">
                    <span className="analysis-output-mark" aria-hidden="true" />
                    <div>
                      <strong>Safe action</strong>
                      <p>What to do right now.</p>
                    </div>
                  </div>
                </div>
              </SpotlightCard>
            )}
          </div>
        </section>
      </div>

      <SiteFooter />
    </div>
  );
}
