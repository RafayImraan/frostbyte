"""Scam detection constants and keyword lists."""

from __future__ import annotations

import re

URL_REGEX: re.Pattern[str] = re.compile(r"(https?://[^\s]+)", re.IGNORECASE)

URGENCY: list[str] = [
    "act now", "urgent", "immediately", "verify immediately", "account suspended",
    "limited time", "expires today", "last chance", "don't delay", "time sensitive",
    "within 24 hours", "final warning", "before it's too late", "response required",
    "action required", "deadline", "expiring", "will be closed", "will be locked",
    "will be deactivated", "will be suspended", "permanent ban", "account closure",
    "immediate action required", "urgent notice", "critical alert", "security alert",
    "time running out", "only minutes left", "hurry", "don't wait", "risk of loss",
    "before midnight", "today only", "final notice", "compliance deadline",
    "respond within", "failure to respond", "non-compliance", "consequences",
    "do not delay", "act today",
]

REWARD: list[str] = [
    "you won", "free money", "lottery", "reward", "claim your prize",
    "congratulations you", "selected winner", "guaranteed prize", "cash reward",
    "you've been chosen", "exclusive offer", "limited offer", "special prize",
    "million dollars", "inheritance", "unclaimed funds", "beneficiary",
    "lotto winner", "jackpot", "sweepstakes", "raffle winner", "prize claim",
    "claim now", "collect your", "receive your", "free gift", "no cost",
    "complimentary", "bonus offer", "additional funds", "unexpected money",
    "fund transfer", "next of kin", "bank transfer alert", "inheritance claim",
    "family inheritance", "unclaimed inheritance", "dormant account",
    "scan this qr code to claim", "scan the qr code to receive money",
    "claim your cashback now", "your cashback is pending",
    "cashback amount is waiting", "reward points will expire today",
    "double your bitcoin", "double your money today", "send 1 btc and get 2",
    "musk giveaway", "free gift card giveaway",
]

AUTHORITY: list[str] = [
    "your bank", "government notice", "irs", "security team", "support desk",
    "account department", "verification department", "compliance office",
    "legal department", "fraud investigation", "law enforcement", "fbi",
    "police report", "court order", "tax authority", "revenue service",
    "social security", "immigration", "customs", "postal service",
    "delivery company", "court notice", "legal notice", "official notice",
    "regulatory authority", "banking authority", "central bank", "finance ministry",
    "cyber crime", "information security", "it department", "system administrator",
    "help desk", "technical support", "customer service", "account manager",
    "claims department", "investigations unit", "special agent", "investigator",
    "supervisor", "manager on duty", "authorized representative",
]

FINANCIAL: list[str] = [
    "send payment", "transfer funds", "wire", "gift card", "bank transfer",
    "wire transfer", "western union", "money gram", "bitcoin payment",
    "crypto payment", "payment required", "processing fee", "handling charge",
    "administrative fee", "service charge", "activation fee", "release fee",
    "clearance fee", "insurance fee", "tax payment", "duty payment",
    "customs fee", "shipping fee", "delivery charge", "verification payment",
    "refundable deposit", "security deposit", "advance payment", "down payment",
    "partial payment", "full payment", "balance due", "outstanding balance",
    "invoice attached", "payment overdue", "past due", "final demand",
    "credit card", "debit card", "bank details", "account number", "routing number",
    "swift code", "iban", "paypal", "venmo", "zelle", "cashapp",
    "apple pay", "google pay", "prepaid card", "reloadable card",
    "send money to easypaisa account", "send money to jazzcash account",
    "easypaisa account number par", "jazzcash account par raqam",
    "pay through easypaisa wallet", "easypaisa number par bhejo",
    "jazzcash number par bhejo", "send via easypaisa", "send via jazzcash",
    "easypaisa mein raqam transfer karo", "jazzcash mein paisay bhejo",
]

CRYPTO: list[str] = [
    "crypto wallet", "seed phrase", "airdrop", "wallet", "bitcoin", "eth",
    "ethereum", "metamask", "phantom", "trust wallet", "coinbase wallet",
    "connect wallet", "wallet connect", "token approval", "smart contract",
    "defi", "yield farming", "staking", "liquidity pool", "nft",
    "opensea", "rarible", "mint", "burn", "swap", "bridge",
    "private key", "recovery phrase", "mnemonic", "12 words", "24 words",
    "gas fee", "gwei", "blockchain", "web3", "dapp",
    "binance", "coinbase", "kraken", "kucoin", "bybit",
    "usdt", "usdc", "sol", "solana", "matic", "polygon",
    "token", "altcoin", "shitcoin", "memecoin", "presale",
    "ico", "ido", "launchpad", "whitelist", "allowlist",
]

TECH_SUPPORT: list[str] = [
    "tech support", "technical support", "computer problem", "virus detected",
    "malware detected", "system infected", "computer compromised", "remote access",
    "teamviewer", "anydesk", "screen share", "remote desktop", "install software",
    "update your computer", "fix your computer", "clean your computer",
    "microsoft support", "apple support", "google support", "windows support",
    "subscription expired", "license expired", "activation key", "product key",
    "your computer is infected", "your system is compromised", "call now",
    "toll free", "helpline", "support number", "customer care",
    "norton refund", "mcafee refund", "geek squad refund",
    "your refund cheque is ready", "refund amount will be credited to your account",
    "claim your subscription refund", "paypal refund of",
    "screen share kar dein", "app install kar ke screen share",
    "quick support app install",
]

ROMANCE: list[str] = [
    "i love you", "my darling", "my love", "sweetheart", "dear",
    "soulmate", "destiny", "meant to be", "true love", "forever",
    "video call", "meet in person", "send money", "help me", "emergency",
    "stranded", "hospital", "medical emergency", "travel money", "visa fee",
    "customs fee", "plane ticket", "lost wallet", "stuck abroad",
    "military deployment", "overseas", "oil rig", "peacekeeping",
    "contractor", "diplomat", "foreign country", "can't access",
    "bank account frozen", "need help", "temporary loan", "pay back",
]

JOB_FRAUD: list[str] = [
    "job offer", "work from home", "remote job", "easy money", "quick cash",
    "no experience needed", "guaranteed income", "passive income", "side hustle",
    "registration fee", "training fee", "equipment fee", "background check fee",
    "start immediately", "high salary", "double your income", "financial freedom",
    "mlm", "network marketing", "pyramid scheme", "recruit", "downline",
    "investment opportunity", "guaranteed returns", "low risk high reward",
    "forex trading", "crypto trading", "binary options", "signals group",
    "insider information", "secret method", "exclusive strategy",
    "earn money by liking videos", "payment per like", "telegram task job",
    "whatsapp task work", "pay fee to start the task job",
    "work visa processing fee", "visa sponsor fee required",
    "copy trading signals", "guaranteed profit every week",
    "double your investment in days",
]

INVOICE: list[str] = [
    "invoice", "payment due", "amount due", "remit payment", "remittance",
    "purchase order", "billing", "statement of account", "account summary",
    "overdue notice", "final notice", "payment reminder", "collection notice",
    "updated invoice", "corrected invoice", "revised invoice", "new invoice",
    "wire instructions", "banking details", "change of account", "updated banking",
    "vendor payment", "supplier payment", "contractor payment", "freelance payment",
]

IMPERSONATION: list[str] = [
    "i am", "i'm the", "this is", "speaking on behalf of", "authorized by",
    "representative of", "acting for", "on behalf of", "as directed by",
    "per request of", "in connection with", "regarding your account",
    "about your recent", "following up on", "in reference to",
]

CONFIRMATION_SEEKING: list[str] = [
    "confirm your identity", "verify your identity", "confirm your account",
    "verify your account", "confirm your details", "verify your details",
    "confirm your email", "verify your email", "confirm your phone",
    "verify your phone", "confirm your password", "re-enter your password",
    "update your information", "review your account", "validate your account",
    "authenticate", "re-authenticate", "prove your identity",
]

DELIVERY_SCAM: list[str] = [
    "your package is held", "package held at customs", "parcel held at customs",
    "your parcel is held", "shipment held", "package on hold", "parcel on hold",
    "undelivered package", "failed delivery attempt", "delivery attempt failed",
    "redelivery fee", "pay the delivery fee", "customs charge is required",
    "pay customs charges", "postage fee is due", "postage due",
    "package will be returned", "confirm your delivery address",
    "update your delivery address", "delivery suspended until payment",
    "fedex delivery notice", "usps delivery notice", "dhl delivery notice",
    "ups delivery notice", "track your parcel here", "pay to release your parcel",
    "parcel release fee", "parcel wapis bhej", "address adhoora hai",
]

CODE_HARVEST: list[str] = [
    "share the otp", "share your otp", "send the otp", "tell us the otp",
    "enter the otp", "otp number", "otp required to", "share the verification code",
    "send us the verification code", "enter the verification code",
    "enter the code sent", "one-time password", "one time password",
    "security code to confirm", "enter your cvv", "cvv number", "card cvv",
    "enter your card pin", "atm pin number", "share your pin",
    "recovery code", "backup verification code", "update your kyc",
    "kyc verification is required", "kyc update required", "your kyc has expired",
    "re-verify your kyc", "complete your kyc now", "send your cnic",
    "cnic number required", "photo of your cnic", "send a photo of your cnic",
    "confirm the code you received", "respond with the code",
    "pin bata do", "atm pin batao", "card number bhej do", "expiry date bata do",
]

LOAN_FRAUD: list[str] = [
    "instant loan approved", "loan approved instantly", "your loan is approved",
    "pre-approved personal loan", "zero percent loan", "loan without documents",
    "loan without any documents", "guaranteed loan approval",
    "loan disbursement fee", "pay the disbursement fee", "loan sanctioned amount",
    "credit card approved instantly", "instant credit card approval",
    "increase your credit limit now", "your credit limit has been increased",
    "apply for instant loan", "loan approved for you",
    "pay processing fee to release your loan",
]

GOVERNMENT_SCAM: list[str] = [
    "arrest warrant has been issued", "warrant issued against you",
    "police will arrest you", "you will be arrested", "virtual arrest",
    "court summons against you", "legal action will be taken against you",
    "tax evasion case registered", "customs has seized your shipment",
    "ehsaas program payment", "ehsaas cash payment",
    "benazir income support payment", "bisp quarterly payment",
    "government grant amount approved", "grant money approved for you",
    "scholarship amount released", "your sim will be blocked",
    "sim card will be blocked", "mobile number will be blocked",
    "fbr has issued notice", "pta has suspended your mobile",
    "verify your identity with nadra", "nadra verification required",
]

SEXTORTION: list[str] = [
    "we recorded you", "we have recorded you", "your webcam footage",
    "hacked your webcam", "we captured your video",
    "your private video has been leaked", "leaked your private video",
    "we will leak your", "pay us or we will leak", "your embarrassing video",
    "i recorded your screen", "your video will be leaked",
    "send money or your video", "your photos will be shared online",
    "we have your photos and videos", "blackmail",
]

BILLING_SCAM: list[str] = [
    "subscription payment failed", "your subscription payment has failed",
    "renew your subscription now to avoid", "your subscription will be cancelled",
    "your subscription will be canceled", "auto renewal payment failed",
    "electricity bill is overdue", "pay your overdue electricity bill",
    "meter will be disconnected", "electricity connection will be cut",
    "connection will be disconnected today", "gas supply will be disconnected",
    "utility bill overdue notice", "pay the bill before disconnection",
    "meter kaat diya jayega", "bijli ka bill adaa nahi hua",
    "free mobile recharge claim", "claim your free recharge",
]

FAMILY_EMERGENCY: list[str] = [
    "your son is in trouble", "your daughter is in trouble",
    "your brother is in trouble", "met with an accident",
    "was in an accident and needs", "hospital bills are due",
    "need money for bail", "bail money is required",
    "released from jail after payment", "i am your son",
    "mom please send money", "dad please send money",
    "stranded at the airport and need money", "your relative has been arrested",
]

URDU_SCAM: list[str] = [
    "apka account band ho jayega", "aapka account band ho jayega",
    "account band kar diya jayega", "fauri tor par paisay bhejo",
    "fauran paisay bhejo", "abhi paisay bhejo", "paisay transfer kar do",
    "easypaisa par paisay bhejo", "jazzcash par paisay bhejo",
    "easypaisa account par raqam bhejo", "otp bata do", "otp bhej do",
    "verification code bata do", "cvv number bata do", "apna cnic bhejo",
    "cnic ki tasveer bhejo", "cnic number bhej do", "aap jeet gaye hain",
    "lottery nikal aayi hai", "inami lottery mein naam aaya hai",
    "ghar bethe paisay kamao", "ghar baithe online kaam karo",
    "like karne par paisay milenge", "bank se bol raha hoon",
    "bank se bol rahi hoon", "bank se baat kar raha hoon",
    "parcel customs mein phans gaya hai", "parcel chhurwane ke liye paisay bhejo",
    "bill jama karwao warna connection band", "connection band ho jayega",
    "yeh offer sirf aaj ke liye hai", "sirf aaj hi ke liye hai",
    "account verify karne ke liye code batao", "password bata do warna account band",
    "\u0627\u067e\u0020\u06a9\u0627\u0020\u0627\u06a9\u0627\u0648\u0646\u0679\u0020\u0628\u0646\u062f\u0020\u06a9\u0631\u0020\u062f\u06cc\u0627\u0020\u062c\u0627\u064a\u06d2\u0020\u06af\u0627",
    "\u067e\u06cc\u0633\u06d2\u0020\u0628\u06be\u06cc\u062c\u0020\u062f\u0648",
    "\u0627\u067e\u0646\u0627\u0020\u0634\u0646\u0627\u062e\u062a\u06cc\u0020\u06a9\u0627\u0631\u0688\u0020\u0628\u06be\u06cc\u062c\u0020\u062f\u0648",
    "\u0627\u067e\u0020\u0627\u0646\u0639\u0627\u0645\u0020\u062c\u06cc\u062a\u0020\u06af\u064a\u06d2\u0020\u06c1\u06cc\u06ba",
    "\u0627\u06a9\u0627\u0648\u0646\u0679\u0020\u062a\u0635\u062f\u06cc\u0642\u0020\u06a9\u0631\u0646\u06d2\u0020\u06a9\u06d2\u0020\u0644\u06cc\u06d2\u0020\u06a9\u0648\u0688\u0020\u0628\u062a\u0627\u0648",
    "\u0641\u0648\u0631\u06cc\u0020\u067e\u06cc\u0633\u06d2\u0020\u0628\u06be\u06cc\u062c\u06cc\u06ba",

    "bank se bol raha hun", "sim band ho jayegi", "mobile number band ho jayega",
    "aapka mobile number band ho jayega", "turant paisa transfer karo",
    "otp bhej dijiye", "abhi paise transfer karo",
    "سيتم ايقاف حسابك", "ارسل رمز التحقق", "ارسل كلمه المرور",
    "قم بتحويل الاموال فورا", "لقد فزت بجايزه",
    "आपका खाता बंद हो जाएगा", "तुरंत पैसे भेजो", "अभी पैसे भेजें",
    "فوراً ایزی پیسہ پر رقم بھیجیں", "سم بند کر دی جائے گی",
    "cnic ki saaf tasveer", "shanakhti card block kar", "cnic bhej dein",
    "anay wala code bata dein", "mobile par anay wala code",
    "safe account mein paisay bhej", "safe account mein bhej do",
    "aapke naam par case darj hai", "giraftari se bachne ke liye",
    "koi risk nahi", "munafa kamao",
]

SHORTENERS: set[str] = {"bit.ly", "t.co", "tinyurl.com", "goo.gl", "buff.ly", "ow.ly", "is.gd", "v.gd", "cutt.ly", "rb.gy"}
SUSPICIOUS_TLDS: set[str] = {".xyz", ".top", ".click", ".live", ".icu", ".buzz", ".fun", ".club", ".work", ".info", ".site", ".online", ".store", ".shop"}
BRANDS: list[str] = ["paypal", "amazon", "netflix", "apple", "microsoft", "coinbase", "binance", "google", "facebook", "meta", "instagram", "whatsapp", "telegram", "twitter", "linkedin", "dropbox", "dhl", "fedex", "ups", "usps", "wellsfargo", "chase", "bankofamerica", "citibank", "hsbc", "barclays", "santander", "revolut", "wise", "stripe", "easypaisa", "jazzcash", "nadra", "daraz", "meezanbank",
    "meezan", "alfalah", "bankalfalah", "hbl", "ubl", "mcb", "nayapay", "sadapay",
    "fbr", "pta", "secp", "ptcl", "zong", "telenor", "ufone", "jazz"]
KNOWN_BAD_DOMAINS: set[str] = {
    "paypal-secure-login.xyz", "secure-paypal-login.xyz",
    "amazon-verify.xyz", "netflix-billing.top", "apple-id-verify.click",
    "microsoft-365.xyz", "coinbase-wallet.xyz", "binance-login.top",
    "google-verify.xyz", "facebook-login.xyz", "instagram-verify.click",
    "whatsapp-web.xyz", "telegram-web.xyz", "dhl-tracking.xyz",
    "fedex-delivery.top", "wells-fargo.xyz", "chase-secure.xyz",
}
