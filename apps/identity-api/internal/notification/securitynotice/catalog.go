package securitynotice

import "github.com/hatefsystems/identity/apps/identity-api/internal/notification"

const snapshotTemplateV1 int16 = 1

type noticeText struct {
	Locale    notification.Locale
	Direction string
	Subject   string
	Guidance  string
	SMSPrefix string
	Sentence  string
}

// The exact T41A revision 1 candidate. Changes to copy or composition require
// a new revision and a compatible reader; the catalog does not admit routes.
var noticeSentencesV1 = map[string]struct{ en, fa string }{
	"password_added":         {"A password was added to your account.", "گذرواژه\u200cای به حساب شما اضافه شد."},
	"password_changed":       {"Your account password was changed.", "گذرواژهٔ حساب شما تغییر کرد."},
	"password_removed":       {"A password was removed from your account.", "گذرواژه\u200cای از حساب شما حذف شد."},
	"passkey_added":          {"A passkey was added to your account.", "کلید عبوری به حساب شما اضافه شد."},
	"passkey_removed":        {"A passkey was removed from your account.", "کلید عبوری از حساب شما حذف شد."},
	"totp_enabled":           {"Authenticator verification was enabled.", "تأیید با رمزساز در حساب شما فعال شد."},
	"totp_replaced":          {"Your authenticator verification setup was replaced.", "تنظیمات تأیید با رمزساز در حساب شما جایگزین شد."},
	"totp_disabled":          {"Authenticator verification was disabled.", "تأیید با رمزساز در حساب شما غیرفعال شد."},
	"email_added":            {"A primary email address was added to your account.", "نشانی ایمیل اصلی به حساب شما اضافه شد."},
	"email_replaced":         {"Your primary email address was replaced.", "نشانی ایمیل اصلی حساب شما جایگزین شد."},
	"email_removed":          {"Your account's primary email address was removed.", "نشانی ایمیل اصلی از حساب شما حذف شد."},
	"email_verified":         {"Your primary email address was verified.", "نشانی ایمیل اصلی حساب شما تأیید شد."},
	"mobile_added":           {"A primary mobile number was added.", "شمارهٔ همراه اصلی به حساب شما اضافه شد."},
	"mobile_replaced":        {"Your primary mobile number was replaced.", "شمارهٔ همراه اصلی حساب شما جایگزین شد."},
	"mobile_removed":         {"Your primary mobile number was removed.", "شمارهٔ همراه اصلی از حساب شما حذف شد."},
	"mobile_verified":        {"Your primary mobile number was verified.", "شمارهٔ همراه اصلی حساب شما تأیید شد."},
	"role_granted":           {"A role was granted on your account.", "نقشی به حساب شما اختصاص یافت."},
	"role_revoked":           {"A role was removed from your account.", "نقشی از حساب شما حذف شد."},
	"mfa_backup_issued":      {"MFA backup codes were issued for your account.", "کدهای پشتیبان احراز هویت چندعاملی صادر شدند."},
	"mfa_backup_regenerated": {"Your MFA backup codes were replaced.", "کدهای پشتیبان احراز هویت چندعاملی جایگزین شدند."},
	"mfa_backup_revoked":     {"Your MFA backup codes were revoked.", "کدهای پشتیبان احراز هویت چندعاملی شما باطل شدند."},
	"mfa_backup_used":        {"One of your MFA backup codes was used.", "از یکی از کدهای پشتیبان احراز هویت چندعاملی شما استفاده شد."},
	"arc_issued":             {"Account recovery codes were issued.", "کدهای بازیابی حساب صادر شدند."},
	"arc_regenerated":        {"Your account recovery codes were replaced.", "کدهای بازیابی حساب شما جایگزین شدند."},
	"arc_revoked":            {"Your account recovery codes were revoked.", "کدهای بازیابی حساب شما باطل شدند."},
	"repair_granted":         {"Permission was granted to repair one sign-in factor.", "برای ترمیم فقط یک عامل احراز هویت حساب شما مجوز صادر شد."},
	"repair_password":        {"Account repair replaced your password.", "گذرواژهٔ شما در فرایند ترمیم حساب جایگزین شد."},
	"repair_passkey":         {"A new passkey was registered during account repair.", "در فرایند ترمیم حساب، یک کلید عبور جدید ثبت شد."},
	"repair_totp":            {"Account repair replaced your authenticator setup.", "در فرایند ترمیم حساب، تنظیمات تأیید با رمزساز جایگزین شد."},
}

func snapshotText(b Binding) (noticeText, bool) {
	sentence, ok := noticeSentencesV1[b.Kind]
	if !ok || b.TemplateRevision != snapshotTemplateV1 {
		return noticeText{}, false
	}
	switch b.Locale {
	case notification.English:
		return noticeText{
			Locale: b.Locale, Direction: "ltr", Sentence: sentence.en,
			Subject:   "Hatef Identity security alert",
			Guidance:  "If you did not expect this change, open Hatef Identity using an address you already know and review your account security.",
			SMSPrefix: "Hatef Identity: ",
		}, true
	case notification.Persian:
		return noticeText{
			Locale: b.Locale, Direction: "rtl", Sentence: sentence.fa,
			Subject:   "هشدار امنیتی هویت هاتف",
			Guidance:  "اگر انتظار این تغییر را نداشتید، سامانهٔ هویت هاتف را از طریق نشانی\u200cای که از قبل می\u200cشناسید باز کنید و امنیت حساب خود را بررسی کنید.",
			SMSPrefix: "هویت هاتف: ",
		}, true
	default:
		return noticeText{}, false
	}
}
