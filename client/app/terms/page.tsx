import Link from "next/link";
import { SiteHeader } from "../../components/SiteHeader";
import { SiteFooter } from "../../components/SiteFooter";

export default function TermsPage() {
  return (
    <div className="min-h-screen bg-ink text-paper">
      <SiteHeader active="home" />
      <div className="mx-auto max-w-2xl px-5 py-16 sm:px-8 lg:py-24">
        <h1 className="text-3xl font-extrabold tracking-tight text-paper mb-8">Terms of Service</h1>
        <p className="text-inkmuted leading-7 mb-6">
          Last updated: December 2026. These terms govern your use of CyberShield.
          By using the Service you agree to these terms.
        </p>

        <h2 className="text-xl font-bold text-paper mt-8 mb-3">1. No Guarantee of Detection</h2>
        <p className="text-inkmuted leading-7 mb-4">
          CyberShield is an automated scam-detection tool. It does not guarantee detection of
          all scams, and it may flag legitimate messages as suspicious (false positives). The
          Service is provided &quot;as is&quot; without warranties of any kind. Always verify through
          official channels before sending money or sharing credentials.
        </p>

        <h2 className="text-xl font-bold text-paper mt-8 mb-3">2. Not Financial or Legal Advice</h2>
        <p className="text-inkmuted leading-7 mb-4">
          The Service does not provide financial, legal, or investment advice. Use of the
          Service is at your own risk. We are not liable for any losses resulting from
          reliance on scan results.
        </p>

        <h2 className="text-xl font-bold text-paper mt-8 mb-3">3. Acceptable Use</h2>
        <p className="text-inkmuted leading-7 mb-4">
          You may not use the Service to scan content you do not have the right to submit,
          to reverse-engineer detection logic, or to automate abuse of the API. Commercial
          users must contact us for a B2B API agreement with SLA.
        </p>

        <h2 className="text-xl font-bold text-paper mt-8 mb-3">4. Limitation of Liability</h2>
        <p className="text-inkmuted leading-7 mb-4">
          To the fullest extent permitted by law, CyberShield and its operators are not liable
          for indirect, incidental, or consequential damages arising from use of the Service.
        </p>

        <h2 className="text-xl font-bold text-paper mt-8 mb-3">5. Changes to Terms</h2>
        <p className="text-inkmuted leading-7 mb-4">
          We may update these terms from time to time. Continued use of the Service constitutes
          acceptance of the revised terms.
        </p>

        <h2 className="text-xl font-bold text-paper mt-8 mb-3">6. Contact</h2>
        <p className="text-inkmuted leading-7 mb-4">
          legal@cybershield.example
        </p>

        <div className="mt-12 pt-8 border-t border-darkline">
          <Link href="/" className="text-accent hover:underline">
            &larr; Back to scanner
          </Link>
        </div>
      </div>
      <SiteFooter />
    </div>
  );
}
