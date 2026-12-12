/** Known values for the policy's list fields, so users pick from a list instead of typing codes. */

export interface CatalogEntry {
  value: string;
  label: string;
  /** Extra search text shown under the label, e.g. file extensions. */
  detail?: string;
  /** Part of the scanner's built-in default (used when the policy's list is empty). */
  builtIn?: boolean;
}

/** What the Presidio analyzer detects in English (`GET /supportedentities?language=en`). */
export const PERSONAL_DATA_TYPES: CatalogEntry[] = [
  { value: 'CREDIT_CARD', label: 'Credit card number' },
  { value: 'US_SSN', label: 'US Social Security number' },
  { value: 'IBAN_CODE', label: 'International bank account number (IBAN)' },
  { value: 'US_BANK_NUMBER', label: 'US bank account number' },
  { value: 'CRYPTO', label: 'Crypto wallet address' },
  { value: 'EMAIL_ADDRESS', label: 'Email address' },
  { value: 'PHONE_NUMBER', label: 'Phone number' },
  { value: 'PERSON', label: "Person's name" },
  { value: 'LOCATION', label: 'Location or address' },
  { value: 'DATE_TIME', label: 'Date or time' },
  { value: 'NRP', label: 'Nationality, religion or political group' },
  { value: 'IP_ADDRESS', label: 'IP address' },
  { value: 'MAC_ADDRESS', label: 'MAC address' },
  { value: 'URL', label: 'Web address (URL)' },
  { value: 'MEDICAL_LICENSE', label: 'Medical license number' },
  { value: 'UK_NHS', label: 'UK NHS number' },
  { value: 'US_DRIVER_LICENSE', label: "US driver's license" },
  { value: 'US_ITIN', label: 'US taxpayer ID (ITIN)' },
  { value: 'US_PASSPORT', label: 'US passport number' },
];

/**
 * Attachment types. The `builtIn` ones must match `DEFAULT_BLOCKED_MIME_TYPES` in
 * scan-pipeline/src/main/java/com/smtpproxy/scan/TikaScanEngine.java (catalogs.test.ts checks).
 */
export const ATTACHMENT_TYPES: CatalogEntry[] = [
  { value: 'application/x-msdownload', label: 'Windows program', detail: '.exe, .dll', builtIn: true },
  { value: 'application/vnd.microsoft.portable-executable', label: 'Windows portable executable', detail: '.exe, .dll, .sys', builtIn: true },
  { value: 'application/x-dosexec', label: 'DOS/Windows executable', detail: '.exe', builtIn: true },
  { value: 'application/x-msdos-program', label: 'MS-DOS program', detail: '.com', builtIn: true },
  { value: 'application/x-msi', label: 'Windows installer', detail: '.msi', builtIn: true },
  { value: 'application/x-bat', label: 'Windows batch file', detail: '.bat, .cmd', builtIn: true },
  { value: 'application/x-powershell', label: 'PowerShell script', detail: '.ps1, .psm1, .psd1', builtIn: true },
  { value: 'application/x-executable', label: 'Linux program', detail: 'ELF', builtIn: true },
  { value: 'application/x-mach-binary', label: 'macOS program', detail: 'Mach-O', builtIn: true },
  { value: 'application/x-sh', label: 'Shell script', detail: '.sh', builtIn: true },
  { value: 'application/javascript', label: 'JavaScript', detail: '.js', builtIn: true },
  { value: 'text/x-python', label: 'Python script', detail: '.py', builtIn: true },
  { value: 'application/java-archive', label: 'Java archive', detail: '.jar', builtIn: true },
  { value: 'application/x-java-applet', label: 'Java applet', detail: '.class', builtIn: true },
  { value: 'application/x-iso9660-image', label: 'Disk image', detail: '.iso', builtIn: true },
  { value: 'application/x-vhd', label: 'Virtual hard disk', detail: '.vhd', builtIn: true },
  { value: 'application/x-vmdk', label: 'VMware disk', detail: '.vmdk', builtIn: true },
  { value: 'application/zip', label: 'ZIP archive', detail: '.zip' },
  { value: 'application/x-7z-compressed', label: '7-Zip archive', detail: '.7z' },
  { value: 'application/x-rar-compressed', label: 'RAR archive', detail: '.rar' },
  { value: 'application/vnd.ms-word.document.macroenabled.12', label: 'Word document with macros', detail: '.docm' },
  { value: 'application/vnd.ms-excel.sheet.macroenabled.12', label: 'Excel workbook with macros', detail: '.xlsm' },
  { value: 'application/vnd.ms-powerpoint.presentation.macroenabled.12', label: 'PowerPoint with macros', detail: '.pptm' },
];

export const isMimeType = (v: string) =>
  /^[a-z0-9][a-z0-9!#$&^_.+-]*\/[a-z0-9][a-z0-9!#$&^_.+-]*$/i.test(v) ? undefined : 'Enter a MIME type, e.g. application/zip';

export const isEntityName = (v: string) =>
  /^[A-Z][A-Z0-9_]*$/.test(v) ? undefined : 'Use capitals, digits and _, e.g. US_SSN';

/** AI inspection categories (Phase 10), by the direction of mail they apply to. */
export const AI_INBOUND_CATEGORIES: CatalogEntry[] = [
  { value: 'BEC_PAYMENT_FRAUD', label: 'Payment fraud (BEC)', detail: 'gift cards, wire transfers, changed bank details' },
  { value: 'BEC_IMPERSONATION', label: 'Executive or vendor impersonation (BEC)', detail: 'display-name spoof, lookalike domain' },
  { value: 'BEC_DATA_REQUEST', label: 'Sensitive data request (BEC)', detail: 'W-2s, employee lists, MFA codes' },
  { value: 'PHISHING', label: 'Phishing', detail: 'fake sign-in pages, credential links' },
  { value: 'SOCIAL_ENGINEERING', label: 'Social engineering', detail: 'urgency, secrecy, authority, rewards' },
];

export const AI_OUTBOUND_CATEGORIES: CatalogEntry[] = [
  { value: 'BEC_ACCOUNT_TAKEOVER', label: 'Account takeover (BEC)', detail: 'own mailbox sending bank-detail changes' },
  { value: 'SOURCE_CODE_LEAK', label: 'Source code or secrets leaving', detail: 'code, keys, passwords' },
  { value: 'FINANCIAL_DATA_LEAK', label: 'Financial data leaving', detail: 'unreleased results, payroll' },
  { value: 'PROPRIETARY_LEAK', label: 'Confidential information leaving', detail: 'proprietary terms, plans' },
  { value: 'TONE', label: 'Hostile or unprofessional tone' },
  { value: 'OFF_BRAND', label: 'Off-brand wording', detail: 'against the brand voice' },
  { value: 'UNAPPROVED_PRICING', label: 'Unapproved price or discount', detail: 'not on the approved price list' },
  { value: 'UNSUPPORTED_CLAIM', label: 'Unsupported claim', detail: 'SLA, certification or promise not in the facts' },
];

export const AI_CATEGORIES: CatalogEntry[] = [...AI_INBOUND_CATEGORIES, ...AI_OUTBOUND_CATEGORIES];
