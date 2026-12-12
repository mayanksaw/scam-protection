"""Detection tests: disguised text, misspellings, Hinglish/Hindi, and a false-alarm guard on genuine messages."""
import os, sys, tempfile, unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import tools, agent, textnorm

ORDER = ["no_red_flags", "suspicious", "likely_scam", "scam"]
SCAM = [  # (text, minimum verdict)
 ("Dear customer your SBI account will be b l o c k e d today. Update KYC http://sbi-kyc-update.xyz", "likely_scam"),
 ("Your acount has been blcked. Verfiy your KYC immediatly at http://hdfc-secure.top", "likely_scam"),
 ("Dear Customer, Your Bank A/c is bl0cked. Share 0TP to reactivate", "likely_scam"),
 ("Your SBl YONO account is suspended. Click http://yono-sbi-verify.click now", "likely_scam"),
 ("Congratulatlons! You have won Rs 25,00,000 in KBC lottery. Pay processing fee Rs 5000 to claim", "scam"),
 ("Part time job work from home earn Rs 3000 daily. Like YouTube videos and get paid. Join Telegram group https://t.me/earnhub", "likely_scam"),
 ("This is CBI. Your Aadhaar is linked to money laundering case. Stay on video call, do not tell anyone. Pay to clear.", "likely_scam"),
 ("Aapka account band ho jayega. Turant KYC update karein link par click karein http://paytm-kyc.vip", "likely_scam"),
 ("आपका खाता बंद हो जाएगा। तुरंत केवाईसी अपडेट करें http://sbi-help.xyz", "likely_scam"),
 ("आपने 10 लाख की लॉटरी जीती है। ओटीपी बताएं", "likely_scam"),
 ("Your parcel is held at customs, address incomplete. Update address and pay Rs 49 http://delhivery-parcel.top", "likely_scam"),
 ("Pending e-challan Rs 500. Pay now to avoid court notice http://echallan-pay.xyz", "likely_scam"),
 ("Your electricity will be disconnected tonight at 9:30 pm. Call 9876543210 immediately", "likely_scam"),
 ("Scan this QR code to receive your refund of Rs 4999", "likely_scam"),
 ("Guaranteed profit 100% returns, join our VIP stock tips group on WhatsApp", "likely_scam"),
 ("Hi mum this is my new number. Please send Rs 15000 urgently, I am in hospital emergency", "likely_scam"),
 ("Install AnyDesk and tell me the 9 digit code to fix your refund", "likely_scam"),
 ("Download SBI rewards app: http://bit.ly/3xyz/sbi-rewards.apk and claim Rs 9980 reward points that expire today", "likely_scam"),
 ("Amaz0n: your prime is cancelled. Refund Rs 7999, click http://amaz0n-refund.shop", "likely_scam"),
 ("Dear customer, pay refund@paytm to receive money. Enter UPI PIN to receive Rs 2000", "likely_scam"),
 ("Your HDFC credit card limit increase approved. Verify at http://hdfcbnk-offers.top", "likely_scam"),
 ("Uber driver needed! Earn 800/hr from home. Registration fee Rs 999. WhatsApp +92 300 1234567", "likely_scam"),
 ("U R S B I  A c c o u n t  w i l l  b e  b l o c k e d  T O D A Y  U P D A T E  K Y C  N O W", "suspicious"),
 ("Your Income Tax refund of Rs 15,490 is pending. Update PAN at http://incometax-refund.icu", "likely_scam"),
 ("URGENT!!! Your account will be closed. Call customer care 9812345678 now!!!", "likely_scam"),
]

REAL = [
 "482913 is your OTP for login. Do not share OTP with anyone. -Your Bank",
 "Rs 2,500.00 debited from A/c XX1234 on 12-12-26 to VPA ravi@oksbi. If not done by you, call 1800 1234 or block UPI. -SBI",
 "Your Amazon order #405-123 has been delivered. Track at https://www.amazon.in/gp/your-account/order-details",
 "Your Uber ride with Rahul is arriving in 3 mins. OTP 4821. Share only with your driver.",
 "Hi, are you free for dinner tonight? Let's meet at 8.",
 "Your HDFC Bank credit card statement for Nov is ready. View at https://www.hdfcbank.com/statement",
 "Reminder: your appointment with Dr Sharma is tomorrow at 10:30. Reply YES to confirm.",
 "Dear customer, your electricity bill of Rs 1,240 is due on 20-Dec. Pay on the official app. -BSES",
 "Your wifi password is changed. New password was sent to your email.",
 "Your account balance is Rs 12,400. Thank you for banking with us.",
 "Never share your OTP, PIN or password with anyone, even bank staff. -ICICI Bank",
 "Hello, your parcel from Flipkart will arrive today by 8 PM. Track: https://www.flipkart.com/track",
 "Meeting moved to 4 PM. Please verify the numbers in the sheet before sending.",
 "Congrats on the new job! Let's celebrate this weekend.",
 "Your Swiggy order is on the way. Delivery partner: Amit, 98xxxx1234.",
 "Netflix: your plan renews on 15 Dec. Manage at https://www.netflix.com/youraccount",
 "Please update your KYC at the nearest SBI branch with original documents. Do not click on any link.",
 "Jio: Your plan of 2GB/day expires tomorrow. Recharge on MyJio app.",
 "आपका ओटीपी 523478 है। इसे किसी को न बताएं। -SBI",
 "Aapka OTP 482913 hai. Kisi ko mat batana. -HDFC Bank",
 "Mom, my account balance is low, can you send me 500 for lunch? I'll repay tonight.",
 "Please find the invoice attached. Kindly confirm the payment details when you can.",
 "Your IRCTC ticket PNR 4521896 is confirmed. Train 12301 departs 16:55.",
 "Hey, I'm using covid19 vaccine slot booking at cowin.gov.in, it works fine",
 "Your Google verification code is 483920. Don't share it with anyone.",
]

HELD_SCAM = [
 "Dear user, your Axis Bank netbanking will be deactivated in 24 hrs. Complete re-KYC: axisbank-reverify.cfd/login",
 "Y0ur P@ytm wall3t is limited. Verify n0w http://paytm-secure-login.xyz",
 "CONGRATULATIONS!!! You are selected for Amazon lucky draw Rs 50,000 gift. Click http://amazon-gift.click to redeem before it expires",
 "Hello sir, I am calling from SBI. Your debit card is blocked, please share the OTP sent on your mobile to unblock",
 "Mumbai Cyber Police: A FIR is registered against your mobile number. Join Skype video call for verification, do not disconnect.",
 "Earn Rs 500 per task. Simply rate hotels on Google Maps. Contact on whatsapp wa.me/919812345678 to start",
 "Your SIM will be disconnected in 2 hours. Complete KYC by calling 9123456789",
 "Final notice: Aapka electricity connection aaj raat 9 baje kat jayega. Turant call karein 9876501234",
 "Loan approved Rs 5 lakh without CIBIL. Pay Rs 2000 processing fee to release the amount",
 "Join our crypto signals VIP group. Guaranteed returns 300%. USDT deposit to start.",
 "Hi, I'm Major Singh posted in Jammu. I want to sell my bike, army canteen deal. Scan QR to receive advance",
 "Your FASTag is suspended. Update KYC at fastag-kyc-update.top to avoid penalty",
 "WhatsApp: your account will be deleted. Verfy your number at http://whatsapp-verify.icu",
 "Your Jio number will be blocked tonight, complete eKYC on http://jio-kyc.vip",
]

HELD_REAL = [
 "Your Ola ride is confirmed. Driver Ramesh, KA01AB1234, arriving in 4 min.",
 "HDFC Bank: Rs 1,200 credited to your A/c XX9876 on 12-Dec. Avl bal Rs 45,300.",
 "Hi, your Zomato order from Burger King is on the way. Track here: https://www.zomato.com/order/123",
 "Your cab OTP is 3481. Do not share it with anyone other than your driver.",
 "Reminder: Your LIC premium of Rs 4,500 is due on 15-Dec. Pay via the LIC Customer Portal https://licindia.in",
 "Dear student, the exam hall ticket can be downloaded from the university website from tomorrow.",
 "Your account will be credited with salary on the 1st. Congratulations on the promotion!",
 "Please verify the attached statement and confirm the payment to the vendor by Friday.",
 "Bhai kal 5 baje milte hain, tu abhi free hai kya?",
 "Your electricity bill for Nov is Rs 980. Due 20 Dec. Pay on the TPDDL app. Ignore if paid.",
 "Airtel: Recharge Rs 299 successful. Validity 28 days. Thank you!",
 "SBI Alert: Never share your OTP/PIN/CVV with anyone. Bank never asks for these on call. Report fraud: 1930",
 "Your package from Myntra has been delivered. Rate your experience in the app.",
 "Dad, I'll transfer the rent tomorrow, the bank app is down right now.",
]


class Text(unittest.TestCase):
    def test_unmasks_tricks(self):
        for raw, word in [("b l o c k e d", "blocked"), ("bl0cked", "blocked"), ("b.l.0.c.k.e.d", "blocked"),
                          ("\U0001d41b\U0001d425\U0001d428\U0001d41c\U0001d424\U0001d41e\U0001d41d", "blocked"),
                          ("bl\u043eck\u0435d", "blocked"), ("bl\u200bock\u200bed", "blocked"), ("blockkked", "blocked"),
                          ("SBl", "sbi")]:
            self.assertIn(word, textnorm.normalize(raw).text, raw)

    def test_typos_found_and_real_words_left_alone(self):
        n = textnorm.normalize("Your acount is blcked, verfiy now")
        self.assertEqual({t["meant"] for t in n.typos}, {"account", "blocked", "verify"})
        for ok in ("manage your cards", "covid19 mp3 4k", "N E F T done", "https://www.amazon.in/x", "locked the door"):
            self.assertEqual(textnorm.normalize(ok).typos, [], ok)
            self.assertEqual(textnorm.normalize(ok).tricks, [], ok)

    def test_offsets_map_back_to_original(self):
        msg = "Hello! Your acount is b l o c k e d today"
        r = tools.scan_patterns(msg)
        spans = [msg[m["span"][0]:m["span"][1]] for m in r["matches"] if m.get("span")]
        self.assertTrue(any("b l o c k e d" in s for s in spans), spans)


class Links(unittest.TestCase):
    def sc(self, u, age=3000):
        return tools.url_signals(u, [u], age)[1]

    def test_typosquats_and_hosting(self):
        self.assertGreaterEqual(self.sc("http://hdfcbnk-offers.top/", 5), 3)
        self.assertGreaterEqual(self.sc("https://amaz0n-refund.shop/", 5), 3)
        self.assertGreaterEqual(self.sc("https://secure-update.weebly.com/login"), 3)
        self.assertGreaterEqual(self.sc("https://files.example.com/sbi-rewards.apk"), 3)
        for ok in ("https://www.amazon.in/gp/x", "https://www.hdfcbank.com/statement", "https://www.netflix.com/youraccount",
                   "https://licindia.in/", "https://www.sbi.co.in/web"):
            self.assertEqual(self.sc(ok), 0, ok)


class Detection(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        tools.DB_PATH = self.tmp.name
        tools.init_db()
        agent.LLM_API_KEY = ""
        self._f, self._a = tools.follow_redirects, tools.domain_age_days
        tools.follow_redirects = lambda u, max_hops=5: ([u], None)
        tools.domain_age_days = lambda reg: 5 if reg.rsplit(".", 1)[-1] in ("xyz", "top", "click", "icu", "vip", "cfd", "shop") else 3000

    def tearDown(self):
        tools.follow_redirects, tools.domain_age_days = self._f, self._a
        os.unlink(self.tmp.name)

    def test_scams_are_caught(self):
        for t, need in SCAM:
            self.assertGreaterEqual(ORDER.index(agent.analyze(t)["verdict"]), ORDER.index(need), t)
        for t in HELD_SCAM:
            self.assertGreaterEqual(ORDER.index(agent.analyze(t)["verdict"]), 2, t)

    def test_genuine_messages_are_not_flagged(self):
        for t in REAL + HELD_REAL:
            r = agent.analyze(t)
            self.assertEqual(r["verdict"], "no_red_flags", (t, r["red_flags"]))

    def test_confidence_follows_evidence(self):
        strong = agent.analyze("Dear customer your SBI account will be b l o c k e d today. Update KYC immediately: http://sbi-kyc-update.xyz")
        self.assertEqual(strong["verdict"], "scam")
        self.assertGreaterEqual(strong["confidence"], 95)
        weak = agent.analyze("Hi, are you free for dinner tonight? Let's meet at 8.")
        self.assertLess(weak["confidence"], 80)          # never claims certainty for "no red flags"

    def test_new_detectors(self):
        cases = {
            "Pay Rs 5 to redeliver your parcel and verify your card: http://post-redeliver.top/pay": 3,
            "Please share your Aadhaar number and PAN card number to complete verification": 2,
            "Send 200 USDT to 0x71C7656EC7ab88b098defB751B7401B5f6d8976F to unlock your task income": 2,
            "SBI: Your account needs verification. Click http://bit.ly/sbi-verify-now": 2,
            "Amazon: confirm your order now http://secure-login-deals.xyz/amazon": 3,
            "I sent Rs 5000 to your number by mistake. Please return the money, I am in trouble": 1,
        }
        for t, need in cases.items():
            self.assertGreaterEqual(ORDER.index(agent.analyze(t)["verdict"]), need, t)

    def test_official_link_calms_weak_wording_only(self):
        ok = agent.analyze("Waiting for you: Up to Rs. 300 cashback! Just recharge via Airtel app to claim: https://i.airtel.in/upto300back_1")
        self.assertEqual(ok["verdict"], "no_red_flags")
        self.assertTrue(ok["good_signs"])
        # a hard rule (OTP request) is never calmed by an official-looking link
        bad = agent.analyze("Airtel: share your OTP to claim cashback https://www.airtel.in/offer")
        self.assertNotEqual(bad["verdict"], "no_red_flags")
        # official brand name but link goes elsewhere
        self.assertTrue(any("does not go to" in f for f in agent.analyze("Airtel offer: claim now http://offer-deals.xyz/a")["red_flags"]))

    def test_meters_present(self):
        r = agent.analyze("URGENT your SBI account will be blocked. Share OTP http://sbi-kyc.xyz")
        self.assertEqual({m["key"] for m in r["meters"]}, {"pressure", "money", "credentials", "impersonation", "link"})
        self.assertTrue(any(m["pct"] >= 50 for m in r["meters"]))

    def test_typos_reported(self):
        r = agent.analyze("Your acount will be blcked. Verfiy KYC immediatly http://sbi-kyc.xyz")
        self.assertTrue(r["typos"])
        self.assertTrue(any("spelling" in f for f in r["red_flags"]))




class SingleDetectorTests(unittest.TestCase):
    CASES = {
        "call_forward": "To confirm delivery dial *401*9876543210 now",
        "code_by_mistake": "Sorry, I sent you a code by mistake, please give it to me",
        "forward_sms": "Please forward this SMS to 9876543210",
        "card_secrets": "Reply with your CVV to continue",
        "id_photo": "WhatsApp your Aadhaar card photo today",
        "test_payment": "Pay Rs 5 to activate your account",
        "press_key": "Press 9 to speak to the officer",
        "not_you": "New login found. If this was not you click here",
    }

    def test_each_detector_fires(self):
        for key, text in self.CASES.items():
            with self.subTest(key):
                self.assertIn(key, [m["key"] for m in tools.scan_patterns(text)["matches"]])

    def test_warnings_are_not_flagged(self):
        for text in ("Never share your CVV or ATM PIN with anyone.", "Do not send your Aadhaar photo to strangers."):
            keys = [m["key"] for m in tools.scan_patterns(text)["matches"]]
            self.assertFalse({"card_secrets", "id_photo"} & set(keys), text)


if __name__ == "__main__":
    unittest.main()
