# -*- coding: utf-8 -*-
import os,json,html,shutil,re
SITE='https://devabdelfatah.github.io/mail-auth-check/'
HERE=os.path.dirname(os.path.abspath(__file__))
OUT=os.environ.get('OUT',HERE)
os.makedirs(OUT+'/en',exist_ok=True)
F_AR={ # id: (title, detail)
'spf_missing':('لا يوجد سجل SPF','لا يوجد سجل TXT يبدأ بـ v=spf1. يمكن لأي خادم الادعاء بأنه يرسل باسم النطاق دون أن يستطيع المستلم التحقق. أضف سجل SPF يسرد خوادمك وينتهي بـ -all أو ~all.'),
'spf_multiple':('أكثر من سجل SPF','وجود أكثر من سجل v=spf1 يجعل نتيجة SPF خطأ دائمًا (permerror) عند كثير من المستقبلين. ادمجها في سجل واحد.'),
'spf_syntax':('صياغة غير صالحة في SPF','يحتوي السجل على مصطلح غير معروف أو ناقص. راجع الصياغة، فقد يتجاهل المستقبل السجل بالكامل.'),
'spf_lookups_exceeded':('تجاوز حد 10 استعلامات DNS','SPF يسمح بـ 10 استعلامات DNS كحد أقصى (include وa وmx وptr وexists وredirect). تجاوزها يسبب permerror. قلّل عدد include أو استبدلها بعناوين ip4/ip6.'),
'spf_lookups_near':('قريب من حد الاستعلامات','عدد الاستعلامات 8 أو 9 من أصل 10. أي إضافة جديدة قد تكسر السجل.'),
'spf_ptr':('استخدام ptr','الآلية ptr بطيئة وغير موصى بها في RFC 7208. استبدلها بـ ip4 أو ip6 أو include.'),
'spf_no_all':('لا توجد آلية all في النهاية','بدون all في آخر السجل لا يوجد حكم على المرسلين غير المذكورين. أنهِ السجل بـ -all أو ~all.'),
'spf_plus_all':('السجل ينتهي بـ +all','هذا يسمح لأي خادم في العالم بالإرسال باسم النطاق، فيلغي فائدة SPF. استبدله بـ -all أو ~all.'),
'spf_neutral':('السجل ينتهي بـ ?all','الحكم محايد، أي لا يحمي من الانتحال. استخدم ~all أو -all.'),
'spf_softfail':('السجل ينتهي بـ ~all','فشل ناعم: الرسائل غير المصرح بها تُعلَّم لكن غالبًا لا تُرفض. مقبول، و -all أقوى بعد التأكد من أن كل المرسلين الشرعيين مذكورون.'),
'spf_hardfail':('السجل ينتهي بـ -all','أقوى حكم: أي مرسل غير مذكور يُعتبر غير مصرح به.'),
'dmarc_missing':('لا يوجد سجل DMARC','لا يوجد سجل TXT على _dmarc يبدأ بـ v=DMARC1. بدونه لا يعرف المستقبل ماذا يفعل بالرسائل المنتحلة، ولا تصلك تقارير. ابدأ بـ v=DMARC1; p=none; rua=mailto:عنوان@نطاقك.'),
'dmarc_multiple':('أكثر من سجل DMARC','وجود أكثر من سجل يجعل المستقبلين يتجاهلون DMARC. أبقِ سجلًا واحدًا.'),
'dmarc_bad_p':('قيمة p غير صالحة','يجب أن تكون p واحدة من none أو quarantine أو reject.'),
'dmarc_p_none':('السياسة p=none (مراقبة فقط)','لا تُتخذ أي إجراءات ضد الرسائل المنتحلة. مناسبة كبداية لجمع التقارير، ثم انتقل إلى quarantine ثم reject.'),
'dmarc_p_quarantine':('السياسة p=quarantine','الرسائل التي تفشل تُوضع في البريد المزعج. جيدة، و reject أقوى عندما تتأكد من سلامة المرسلين.'),
'dmarc_p_reject':('السياسة p=reject','أقوى سياسة: الرسائل المنتحلة تُرفض.'),
'dmarc_pct':('السياسة تُطبق على جزء من الرسائل (pct={0})','pct أقل من 100 يعني أن السياسة تطبق على نسبة فقط. ارفعها إلى 100 عند الاستعداد.'),
'dmarc_no_rua':('لا يوجد عنوان تقارير rua','بدون rua لن تصلك التقارير المجمعة التي تكشف من يرسل باسم نطاقك.'),
'dmarc_sp_weaker':('سياسة النطاقات الفرعية sp أضعف','sp أضعف من p، فيمكن انتحال النطاقات الفرعية بسهولة أكبر.'),
'dkim_missing':('لم يُعثر على مفتاح DKIM للمحدد {0}','لا يوجد سجل TXT على هذا المحدد. تأكد من اسم المحدد من ترويسة DKIM-Signature في رسالة حقيقية.'),
'dkim_revoked':('مفتاح DKIM ملغى','قيمة p فارغة، أي أن المفتاح ملغى ولن تنجح التوقيعات به.'),
'dkim_weak':('مفتاح DKIM ضعيف على الأرجح','طول المفتاح يبدو 1024 بت أو أقل. الموصى به 2048 بت.'),
'dkim_testing':('DKIM في وضع الاختبار (t=y)','المستقبلون قد يتجاهلون النتيجة. أزل t=y عند الانتهاء من الاختبار.'),
'dkim_ok':('مفتاح DKIM موجود وصالح','وُجد سجل مفتاح عام بطول معقول لهذا المحدد. هذا لا يثبت أن الرسائل موقعة فعلًا.'),
'mx_none':('لا توجد سجلات MX','النطاق لا يستقبل بريدًا. إذا كان لا يرسل بريدًا أيضًا فالأفضل أن يكون SPF هو v=spf1 -all وDMARC بسياسة reject.'),
'mx_null':('MX فارغ (Null MX)','النطاق يعلن صراحة أنه لا يستقبل بريدًا.'),
'mx_ok':('{0} من خوادم الاستقبال (MX)','النطاق مهيأ لاستقبال البريد.'),
}
F_EN={
'spf_missing':('No SPF record','No TXT record starts with v=spf1. Any server can claim to send as this domain and receivers cannot check it. Add an SPF record that lists your senders and ends with -all or ~all.'),
'spf_multiple':('More than one SPF record','Several v=spf1 records cause a permanent error (permerror) at many receivers. Merge them into one record.'),
'spf_syntax':('Invalid SPF syntax','The record has an unknown or incomplete term. Review the syntax, because a receiver may ignore the whole record.'),
'spf_lookups_exceeded':('More than 10 DNS lookups','SPF allows at most 10 DNS lookups (include, a, mx, ptr, exists, redirect). Going over causes permerror. Remove includes or replace them with ip4 or ip6 ranges.'),
'spf_lookups_near':('Close to the lookup limit','The record uses 8 or 9 of the 10 allowed lookups. One more include can break it.'),
'spf_ptr':('Uses ptr','The ptr mechanism is slow and discouraged by RFC 7208. Replace it with ip4, ip6 or include.'),
'spf_no_all':('No all mechanism at the end','Without all at the end there is no verdict for senders that are not listed. End the record with -all or ~all.'),
'spf_plus_all':('Record ends with +all','This lets any server in the world send as the domain, which cancels the point of SPF. Use -all or ~all.'),
'spf_neutral':('Record ends with ?all','The verdict is neutral, so it does not protect against spoofing. Use ~all or -all.'),
'spf_softfail':('Record ends with ~all','Soft fail: unauthorized mail is usually marked but not rejected. Acceptable. -all is stronger once every legitimate sender is listed.'),
'spf_hardfail':('Record ends with -all','The strongest verdict: any sender not listed is treated as unauthorized.'),
'dmarc_missing':('No DMARC record','No TXT record at _dmarc starts with v=DMARC1. Without it receivers do not know what to do with spoofed mail and you get no reports. Start with v=DMARC1; p=none; rua=mailto:address@your-domain.'),
'dmarc_multiple':('More than one DMARC record','Several records make receivers ignore DMARC. Keep a single record.'),
'dmarc_bad_p':('Invalid p value','p must be one of none, quarantine or reject.'),
'dmarc_p_none':('Policy p=none (monitoring only)','No action is taken against spoofed mail. Fine as a start to collect reports, then move to quarantine and then reject.'),
'dmarc_p_quarantine':('Policy p=quarantine','Failing mail goes to spam. Good. reject is stronger once you are sure legitimate senders pass.'),
'dmarc_p_reject':('Policy p=reject','The strongest policy: spoofed mail is rejected.'),
'dmarc_pct':('Policy applies to part of the mail (pct={0})','pct below 100 applies the policy to a share of mail only. Raise it to 100 when ready.'),
'dmarc_no_rua':('No rua reporting address','Without rua you will not receive the aggregate reports that show who sends as your domain.'),
'dmarc_sp_weaker':('Subdomain policy sp is weaker','sp is weaker than p, so subdomains are easier to spoof.'),
'dkim_missing':('No DKIM key found for selector {0}','No TXT record exists at this selector. Confirm the selector name from the DKIM-Signature header of a real message.'),
'dkim_revoked':('DKIM key is revoked','The p value is empty, which means the key is revoked and signatures using it will fail.'),
'dkim_weak':('DKIM key is probably weak','The key length looks like 1024 bits or less. 2048 bits is recommended.'),
'dkim_testing':('DKIM is in test mode (t=y)','Receivers may ignore the result. Remove t=y when testing is finished.'),
'dkim_ok':('DKIM key found and looks valid','A public key record of reasonable length exists for this selector. This does not prove mail is actually signed.'),
'mx_none':('No MX records','The domain does not receive mail. If it does not send mail either, the best setup is SPF v=spf1 -all and a DMARC reject policy.'),
'mx_null':('Null MX','The domain states explicitly that it does not receive mail.'),
'mx_ok':('{0} mail receiving host(s) (MX)','The domain is set up to receive mail.'),
}
AR={'lang':'ar','dir':'rtl','title':'فاحص مصادقة البريد | افحص SPF وDMARC وDKIM لأي نطاق',
'desc':'أداة مجانية تفحص سجلات SPF وDMARC وDKIM وMX لأي نطاق، تعطي درجة وتشرح كل مشكلة وطريقة إصلاحها. تعمل في متصفحك دون حساب.',
'kw':'فحص SPF, فحص DMARC, DKIM, انتحال البريد الإلكتروني, أمان البريد, سجلات DNS','ogt':'فاحص مصادقة البريد: SPF وDMARC وDKIM','ogd':'افحص حماية نطاقك من انتحال البريد الإلكتروني خلال ثوانٍ.',
'skip':'انتقل إلى المحتوى','themearia':'تبديل الوضع الليلي والنهاري','lang':'English','langaria':'Switch to English',
'pill':'مجاني · مفتوح المصدر · بدون حساب','h1a':'هل يستطيع أحد انتحال','h1b':'بريد نطاقك؟',
'lead':'اكتب اسم النطاق لتحصل على درجة وتقرير مفصل عن SPF وDMARC وDKIM وسجلات MX، مع طريقة إصلاح كل مشكلة.',
'lbl':'النطاق','ph':'example.com','lbls':'محدد DKIM (اختياري)','phs':'selector1','go':'افحص','busy':'جارٍ الفحص','try':'جرّب:',
'hint':'الفحص يستعلم سجلات DNS العامة فقط. اسم النطاق يُرسل إلى خدمة Cloudflare DNS عبر HTTPS لجلب السجلات، ولا يُرسل شيء آخر.',
'grade':'الدرجة','of':'من 100','secSpf':'SPF','secDmarc':'DMARC','secDkim':'DKIM','secMx':'MX','rec':'السجل','none':'لا يوجد',
'lookups':'استعلامات DNS في SPF','cp':'نسخ التقرير','json':'تنزيل JSON','another':'نطاق آخر',
'e_invalid':'اكتب اسم نطاق صالحًا مثل example.com.','e_sel':'اسم المحدد غير صالح. استخدم حروفًا وأرقامًا ونقاطًا وشرطات فقط.','e_net':'تعذر جلب سجلات DNS. تحقق من الاتصال وحاول مرة أخرى.',
'copied':'تم النسخ.','copyfail':'تعذر النسخ.',
'how':'ما الذي يفحصه؟','how1':'SPF: من يحق له الإرسال باسم النطاق، وعدد استعلامات DNS، ونهاية السجل.','how2':'DMARC: السياسة (none أو quarantine أو reject) والنسبة وعناوين التقارير وسياسة النطاقات الفرعية.','how3':'DKIM: وجود المفتاح العام لمحدد تدخله، وطوله، وهل هو ملغى.','how4':'MX: هل النطاق مهيأ لاستقبال البريد.',
'limits':'حدود الأداة','limitsp':'الأداة تقرأ السجلات المنشورة فقط. لا ترسل رسائل ولا تتحقق من توقيع فعلي ولا تعرف محددات DKIM تلقائيًا. الدرجة تقدير مبني على قواعد ثابتة وليست شهادة أمان.',
'faqh':'أسئلة شائعة','q1':'هل يمكن لأي شخص فحص أي نطاق؟','a1':'نعم، السجلات المفحوصة عامة أصلًا في DNS. الأداة لا تتصل بخوادم البريد الخاصة بالنطاق.','q2':'ما الفرق بين SPF وDKIM وDMARC؟','a2':'SPF يحدد الخوادم المصرح لها بالإرسال، وDKIM يوقّع الرسائل بمفتاح، وDMARC يربط الاثنين بعنوان From ويحدد ماذا يفعل المستقبل عند الفشل.','q3':'من أين أعرف محدد DKIM؟','a3':'افتح رسالة حقيقية أرسلها النطاق، واعرض ترويسات الرسالة، وابحث في DKIM-Signature عن الحقل s=.',
'foot':'مفتوح المصدر برخصة MIT.','by':'من تطوير','src':'الكود المصدري','og':'ar_AR','alt':'en_US','f':F_AR,
'ld':'أداة مجانية تفحص سجلات SPF وDMARC وDKIM وMX لأي نطاق وتعطي درجة وإرشادات إصلاح.'}
EN={'lang':'en','dir':'ltr','title':'Mail Auth Check | Check SPF, DMARC and DKIM for any domain',
'desc':'A free tool that checks the SPF, DMARC, DKIM and MX records of any domain, gives a score and explains every issue and how to fix it. Runs in your browser, no account.',
'kw':'SPF checker, DMARC checker, DKIM, email spoofing, email security, DNS records','ogt':'Mail Auth Check: SPF, DMARC and DKIM','ogd':'See in seconds whether your domain is protected against email spoofing.',
'skip':'Skip to content','themearia':'Toggle dark and light mode','lang':'العربية','langaria':'التبديل إلى العربية',
'pill':'Free · Open source · No account','h1a':'Can anyone spoof','h1b':'your domain\'s email?',
'lead':'Enter a domain to get a score and a detailed report on SPF, DMARC, DKIM and MX records, with a fix for every problem.',
'lbl':'Domain','ph':'example.com','lbls':'DKIM selector (optional)','phs':'selector1','go':'Check','busy':'Checking','try':'Try:',
'hint':'The check reads public DNS records only. The domain name is sent to Cloudflare DNS over HTTPS to fetch the records, and nothing else is sent.',
'grade':'Grade','of':'of 100','secSpf':'SPF','secDmarc':'DMARC','secDkim':'DKIM','secMx':'MX','rec':'Record','none':'None',
'lookups':'SPF DNS lookups','cp':'Copy report','json':'Download JSON','another':'Another domain',
'e_invalid':'Enter a valid domain name such as example.com.','e_sel':'The selector is not valid. Use letters, digits, dots and hyphens only.','e_net':'Could not fetch DNS records. Check your connection and try again.',
'copied':'Copied.','copyfail':'Could not copy.',
'how':'What it checks','how1':'SPF: who may send as the domain, the DNS lookup count and how the record ends.','how2':'DMARC: the policy (none, quarantine or reject), the percentage, report addresses and the subdomain policy.','how3':'DKIM: whether the public key exists for a selector you enter, its length and whether it is revoked.','how4':'MX: whether the domain is set up to receive mail.',
'limits':'Limits','limitsp':'The tool reads published records only. It does not send mail, verify a real signature or discover DKIM selectors on its own. The score is an estimate from fixed rules, not a security certificate.',
'faqh':'Frequently asked questions','q1':'Can anyone check any domain?','a1':'Yes. The records checked are already public in DNS. The tool does not contact the domain\'s mail servers.','q2':'What is the difference between SPF, DKIM and DMARC?','a2':'SPF lists the servers allowed to send, DKIM signs messages with a key, and DMARC ties both to the From address and says what a receiver should do on failure.','q3':'How do I find my DKIM selector?','a3':'Open a real message the domain sent, view the message headers and look for the s= field in DKIM-Signature.',
'foot':'Open source under the MIT license.','by':'Built by','src':'Source code','og':'en_US','alt':'ar_AR','f':F_EN,
'ld':'A free tool that checks the SPF, DMARC, DKIM and MX records of any domain and gives a score with fix guidance.'}
ICONS='''<svg width="0" height="0" style="position:absolute" aria-hidden="true" focusable="false"><defs>
<symbol id="i-mail" viewBox="0 0 24 24"><rect x="3" y="5" width="18" height="14" rx="2"/><path d="M3 7l9 6 9-6"/></symbol>
<symbol id="i-theme" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 3a9 9 0 010 18z" fill="currentColor"/></symbol>
<symbol id="i-lang" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18"/></symbol>
</defs></svg>'''
ic=lambda n:'<svg class="ic" aria-hidden="true"><use href="#i-%s"/></svg>'%n
CSS='''
:root{color-scheme:dark;--bg:#0a0e17;--panel:#111826;--panel2:#0c111c;--line:rgba(255,255,255,.1);--text:#eef2ff;--muted:#a3b0c8;--accent:#70f0c0;--accent2:#6cc8ff;--red:#ff707d;--amber:#f5c46c}
:root[data-theme=light]{color-scheme:light;--bg:#f3f6fb;--panel:#fff;--panel2:#eaf0f8;--line:rgba(10,20,40,.12);--text:#101828;--muted:#4b566c;--accent:#0a8a62;--accent2:#1b64c0;--red:#c92a3a;--amber:#a86a10}
*{box-sizing:border-box;margin:0}html{scroll-behavior:smooth}
body{font-family:'Cairo',system-ui,'Segoe UI',Tahoma,sans-serif;background:var(--bg);color:var(--text);line-height:1.85;overflow-x:hidden}
a{color:inherit;text-decoration:none}button,input{font:inherit;color:inherit}:focus-visible{outline:2px solid var(--accent);outline-offset:3px}
.wrap{max-width:1000px;margin:0 auto;padding:0 20px}.hidden{display:none!important}
.ic{width:1.2em;height:1.2em;fill:none;stroke:currentColor;stroke-width:2;stroke-linecap:round;stroke-linejoin:round;flex-shrink:0}
header{position:sticky;top:0;z-index:10;background:color-mix(in srgb,var(--bg) 88%,transparent);backdrop-filter:blur(12px);border-bottom:1px solid var(--line)}
.bar{display:flex;align-items:center;justify-content:space-between;height:66px;gap:12px}
.logo{display:flex;align-items:center;gap:10px;font-weight:900}.logo i{width:38px;height:38px;border-radius:12px;background:linear-gradient(140deg,#8affd2,#4ea8ff);display:grid;place-items:center;color:#07131b}
.tools{display:flex;gap:10px}.ib{height:40px;min-width:40px;padding:0 12px;border-radius:12px;border:1px solid var(--line);background:var(--panel);cursor:pointer;display:inline-flex;align-items:center;justify-content:center;gap:6px;font-weight:700;font-size:.85rem}
.hero{text-align:center;padding:64px 0 28px}.pill{display:inline-block;padding:4px 16px;border:1px solid var(--line);border-radius:99px;color:var(--accent);font-size:.85rem;margin-bottom:20px}
h1{font-size:clamp(1.9rem,5vw,3.2rem);line-height:1.5;font-weight:900}h1 span{background:linear-gradient(90deg,var(--accent),var(--accent2));-webkit-background-clip:text;background-clip:text;color:transparent}
.lead{color:var(--muted);max-width:640px;margin:18px auto 0}
.card{background:var(--panel);border:1px solid var(--line);border-radius:22px;padding:clamp(18px,4vw,30px)}
form{display:grid;grid-template-columns:2fr 1fr auto;gap:12px;align-items:end}
label{display:block;font-weight:600;font-size:.9rem;margin-bottom:6px}
input{width:100%;padding:12px 14px;border-radius:12px;border:1px solid var(--line);background:var(--panel2);direction:ltr;text-align:left}
.btn{border:0;cursor:pointer;border-radius:13px;padding:13px 28px;font-weight:800;background:linear-gradient(110deg,#87ffd2,#6cc8ff);color:#07131b}.btn:disabled{opacity:.6;cursor:wait}
.g{background:var(--panel2);color:var(--text);border:1px solid var(--line);font-weight:600}
.hint{font-size:.82rem;color:var(--muted);margin-top:14px}.err{color:var(--red);margin-top:12px}
.chips{display:flex;flex-wrap:wrap;gap:8px;margin-top:16px;align-items:center;font-size:.85rem;color:var(--muted)}.chip{border:1px solid var(--line);background:var(--panel2);border-radius:10px;padding:3px 14px;cursor:pointer;color:var(--muted)}
.res{margin-top:22px}.head{display:flex;align-items:center;gap:22px;flex-wrap:wrap;padding-bottom:20px;border-bottom:1px solid var(--line)}
.ring{--s:0deg;--c:var(--accent);width:96px;height:96px;border-radius:50%;background:conic-gradient(var(--c) var(--s),var(--line) var(--s));display:grid;place-items:center}.ring div{width:78px;height:78px;border-radius:50%;background:var(--panel);display:grid;place-items:center;text-align:center;line-height:1.1}
.ring b{font-size:2rem}.ring small{font-size:.7rem;color:var(--muted)}
.sec{margin-top:22px}.sec h3{font-size:1.05rem;display:flex;gap:10px;align-items:center}.rec{direction:ltr;text-align:left;word-break:break-all;font-family:ui-monospace,Consolas,monospace;font-size:.8rem;background:var(--panel2);border:1px solid var(--line);border-radius:12px;padding:10px 12px;margin:10px 0;color:var(--muted)}
.f{display:flex;gap:12px;padding:10px 0;border-bottom:1px solid var(--line)}.f:last-child{border:0}.dot{width:10px;height:10px;border-radius:50%;margin-top:11px;flex-shrink:0}
.danger .dot{background:var(--red)}.warning .dot{background:var(--amber)}.info .dot{background:var(--accent2)}.ok .dot{background:var(--accent)}
.f b{display:block}.f span{color:var(--muted);font-size:.88rem}.acts{display:flex;flex-wrap:wrap;gap:10px;margin-top:22px}
section.s{padding:48px 0 0}h2{font-size:1.6rem;font-weight:900;margin-bottom:12px}ul.l{padding-inline-start:20px;color:var(--muted)}
details{border:1px solid var(--line);border-radius:14px;background:var(--panel);padding:2px 18px;margin-bottom:10px}summary{cursor:pointer;font-weight:700;padding:12px 0}details p{color:var(--muted);padding-bottom:14px}
footer{margin-top:64px;border-top:1px solid var(--line);padding:28px 0;color:var(--muted);font-size:.9rem;text-align:center}
#toast{position:fixed;bottom:24px;left:50%;transform:translateX(-50%);background:var(--panel);border:1px solid var(--line);padding:10px 20px;border-radius:12px;z-index:50}
.skip{position:absolute;inset-inline-start:-999px;top:8px;background:var(--accent);color:#07131b;padding:8px 14px;border-radius:8px;z-index:99}.skip:focus{inset-inline-start:8px}
@media(max-width:720px){form{grid-template-columns:1fr}.btn{width:100%}}
@media(prefers-reduced-motion:reduce){*{scroll-behavior:auto!important}}
'''
lib=open(HERE+'/src/lib.js',encoding='utf-8').read()
app=open(HERE+'/src/app.js',encoding='utf-8').read()
def build(D,O):
    lang=D['lang'] if False else ('ar' if D is AR else 'en')
    base='../' if lang=='en' else ''
    self_url=SITE if lang=='ar' else SITE+'en/'
    ea=html.escape
    def e(x):
        x=html.escape(x)
        return re.sub(r'([A-Za-z0-9][A-Za-z0-9.+/=\-]*)',r'<bdi>\1</bdi>',x) if lang=='ar' else x
    faq=''.join('<details><summary>%s</summary><p>%s</p></details>'%(e(D['q%d'%i]),e(D['a%d'%i])) for i in (1,2,3))
    how=''.join('<li>%s</li>'%e(D['how%d'%i]) for i in (1,2,3,4))
    ld={"@context":"https://schema.org","@graph":[{"@type":"WebApplication","name":"Mail Auth Check","url":self_url,"applicationCategory":"SecurityApplication","operatingSystem":"Any","inLanguage":lang,"offers":{"@type":"Offer","price":"0","priceCurrency":"USD"},"description":D['ld'],"image":SITE+"og.png","author":{"@type":"Person","name":"Abdelfattah Abdelhamed","url":"https://github.com/DevAbdelfatah"}},
      {"@type":"FAQPage","inLanguage":lang,"mainEntity":[{"@type":"Question","name":D['q%d'%i],"acceptedAnswer":{"@type":"Answer","text":D['a%d'%i]}} for i in (1,2,3)]}]}
    keys=['e_invalid','e_sel','e_net','copied','copyfail','busy','go','none','lookups','secSpf','secDmarc','secDkim','secMx','rec','grade','of']
    dict_={k:D[k] for k in keys}; dict_['f']={k:{'t':v[0],'d':v[1]} for k,v in D['f'].items()}
    a=app.replace('/*LIB*/',lib).replace('/*DICT*/',json.dumps(dict_,ensure_ascii=False)).replace('/*CFG*/',json.dumps({'lang':lang,'other':base+('en/' if lang=='ar' else '')}))
    return f'''<!DOCTYPE html>
<html lang="{lang}" dir="{D['dir']}"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{ea(D['title'])}</title><meta name="description" content="{ea(D['desc'])}"><meta name="keywords" content="{ea(D['kw'])}">
<meta name="author" content="Abdelfattah Abdelhamed"><meta name="robots" content="index, follow, max-image-preview:large"><meta name="theme-color" content="#0a0e17">
<link rel="canonical" href="{self_url}"><link rel="alternate" hreflang="ar" href="{SITE}"><link rel="alternate" hreflang="en" href="{SITE}en/"><link rel="alternate" hreflang="x-default" href="{SITE}">
<meta property="og:type" content="website"><meta property="og:site_name" content="Mail Auth Check"><meta property="og:locale" content="{D['og']}"><meta property="og:locale:alternate" content="{D['alt']}">
<meta property="og:title" content="{ea(D['ogt'])}"><meta property="og:description" content="{ea(D['ogd'])}"><meta property="og:url" content="{self_url}"><meta property="og:image" content="{SITE}og.png"><meta property="og:image:width" content="1200"><meta property="og:image:height" content="630"><meta property="og:image:alt" content="Mail Auth Check">
<meta name="twitter:card" content="summary_large_image"><meta name="twitter:title" content="{ea(D['ogt'])}"><meta name="twitter:description" content="{ea(D['ogd'])}"><meta name="twitter:image" content="{SITE}og.png">
<link rel="icon" href="{base}favicon.svg" type="image/svg+xml">
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Cairo:wght@400;600;700;900&display=swap" rel="stylesheet">
<script type="application/ld+json">{json.dumps(ld,ensure_ascii=False)}</script>
<script>try{{var l=localStorage.getItem('dev-lang');if(l&&l!=='{lang}')location.replace('{base}'+('{lang}'==='ar'?'en/':''))}}catch(x){{}}</script>
<style>{CSS}</style></head><body>{ICONS}
<a class="skip" href="#app">{ea(D['skip'])}</a>
<header><div class="wrap bar"><a class="logo" href="{self_url}"><i>{ic('mail')}</i><span>Mail Auth Check</span></a>
<div class="tools"><button class="ib" id="lb" type="button" lang="{'en' if lang=='ar' else 'ar'}" aria-label="{ea(D['langaria'])}">{ic('lang')}<span>{ea(D['lang'])}</span></button>
<button class="ib" id="tb" type="button" aria-label="{ea(D['themearia'])}">{ic('theme')}</button></div></div></header>
<main class="wrap"><section class="hero"><span class="pill">{e(D['pill'])}</span><h1>{e(D['h1a'])}<br><span>{e(D['h1b'])}</span></h1><p class="lead">{e(D['lead'])}</p></section>
<section id="app"><div class="card"><form id="f" novalidate>
<div><label for="d">{e(D['lbl'])}</label><input id="d" type="text" inputmode="url" autocomplete="off" autocapitalize="none" spellcheck="false" maxlength="253" placeholder="{ea(D['ph'])}"></div>
<div><label for="s">{e(D['lbls'])}</label><input id="s" type="text" autocomplete="off" autocapitalize="none" spellcheck="false" maxlength="63" placeholder="{ea(D['phs'])}"></div>
<button class="btn" id="go" type="submit">{e(D['go'])}</button></form>
<p class="err hidden" id="err" role="alert"></p>
<div class="chips"><span>{e(D['try'])}</span><button class="chip" type="button" data-d="github.com">github.com</button><button class="chip" type="button" data-d="google.com">google.com</button><button class="chip" type="button" data-d="example.com">example.com</button></div>
<p class="hint">{e(D['hint'])}</p></div>
<div class="card res hidden" id="res" aria-live="polite"><div class="head"><div class="ring" id="ring"><div><b id="gr"></b><small id="sc"></small></div></div><div><h2 id="dn" style="margin:0;direction:ltr;text-align:start"></h2></div></div><div id="secs"></div>
<div class="acts"><button class="btn g" type="button" id="cp">{e(D['cp'])}</button><button class="btn g" type="button" id="js">{e(D['json'])}</button><button class="btn g" type="button" id="nw">{e(D['another'])}</button></div></div></section>
<section class="s"><h2>{e(D['how'])}</h2><ul class="l">{how}</ul></section>
<section class="s"><h2>{e(D['limits'])}</h2><p class="l" style="color:var(--muted)">{e(D['limitsp'])}</p></section>
<section class="s"><h2>{e(D['faqh'])}</h2>{faq}</section></main>
<footer><div class="wrap">{e(D['by'])} Abdelfattah Abdelhamed · <a href="https://github.com/DevAbdelfatah/mail-auth-check" rel="noopener"><u>{e(D['src'])}</u></a><br>&copy; <span id="yr"></span> · {e(D['foot'])}</div></footer>
<div id="toast" class="hidden" role="status"></div><script>{a}</script></body></html>
'''
open(OUT+'/index.html','w',encoding='utf-8').write(build(AR,EN))
open(OUT+'/en/index.html','w',encoding='utf-8').write(build(EN,AR))
open(OUT+'/favicon.svg','w').write('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="16" fill="#70f0c0"/><rect x="14" y="19" width="36" height="26" rx="4" fill="#07131b"/><path d="M16 22l16 12 16-12" fill="none" stroke="#70f0c0" stroke-width="3"/></svg>\n')
open(OUT+'/robots.txt','w').write('User-agent: *\nAllow: /\n\nSitemap: '+SITE+'sitemap.xml\n')
open(OUT+'/sitemap.xml','w').write('<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">\n'+''.join('<url><loc>%s</loc><lastmod>2026-11-28</lastmod><xhtml:link rel="alternate" hreflang="ar" href="%s"/><xhtml:link rel="alternate" hreflang="en" href="%sen/"/></url>\n'%(u,SITE,SITE) for u in (SITE,SITE+'en/'))+'</urlset>\n')
print('built')
