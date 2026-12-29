<div dir="rtl">

# 2. رحلة قاعدة واحدة جوه البرنامج

هنمشي ورا قاعدة واحدة من أول ما تتكتب لحد ما الـ kernel ينفذها. كل ناتج هنا متاخد من تشغيل حقيقي.

## الصورة الكبيرة

</div>

```
 shop.pol ─► parser ─► validate ─► analysis ─► nftgen ─► selfcheck ─► shop.nft
  (نص)       (AST)       (IR)     (تحذيرات)   (الناتج)   (مراجعة)     (ملف)
                │           │                                  │
                └─ غلط؟ ────┴── وقف، ومفيش ملف بيطلع ◄─────────┘
```

<div dir="rtl">

الملف اللي بيرتب الخطوات دي ورا بعض هو <code dir="ltr">polc/compiler.py</code>، وهو حوالي 80 سطر بس. لو حد طلب منك تفتح ملف واحد وتشرح منه المشروع، افتح ده.

## المدخل

</div>

```
policy    shop
direction forward
default   deny
stateful  yes

net terminals   = 10.20.0.0/24
net broken      = 10.20.0.66
net payment     = 10.50.1.10
port https      = 443

rule R1 allow tcp from terminals to payment port https
rule R2 deny  tcp from broken    to payment port https
```

<div dir="rtl">

سطر سطر:
- <code dir="ltr">policy shop</code>: اسم السياسة، وهيبقى اسم الـ table: <code dir="ltr">polc_shop</code>.
- <code dir="ltr">direction forward</code>: بنحمي اللي معدي من خلال الجهاز.
- <code dir="ltr">default deny</code>: أي حاجة مش مكتوبة ممنوعة.
- <code dir="ltr">stateful yes</code>: الردود تعدي لوحدها.
- <code dir="ltr">net</code> و <code dir="ltr">port</code>: أسماء بنديها للعناوين والبورتات عشان القواعد تتقري كأنها جملة.
- <code dir="ltr">rule</code>: اسم القاعدة، القرار، البروتوكول، من، إلى، البورت.

## الخطوة 1: parser.py يفهم شكل الجملة

بياخد سطر <code dir="ltr">rule R2 deny tcp from broken to payment port https</code> ويقطعه كلمات، ومع كل كلمة بيحفظ **رقم السطر والعمود**. وبعدين يتأكد إن الترتيب صح: بعد اسم القاعدة لازم قرار، وبعده بروتوكول، وبعده <code dir="ltr">from</code>.

الناتج (AST) لسه فيه الأسماء زي ما كتبتها: المصدر "broken".

حاجة حلوة تقولها: لو سطر فيه غلط، الـ parser بيسجل الخطأ **ويكمل للسطر اللي بعده**. فبتشوف كل الأخطاء مرة واحدة بدل ما تصلح واحد يطلعلك التاني.

## الخطوة 2: validate.py يفهم المعنى

- يدور على "broken" ويلاقيه <code dir="ltr">10.20.0.66</code>.
- يتأكد إن العناوين سليمة، والبورت بين 1 و65535، ومفيش قاعدتين بنفس الاسم.
- لو الاسم مش موجود، بيدور على أقرب اسم شبهه.

لو كتبت <code dir="ltr">htps</code> بدل <code dir="ltr">https</code>، ده اللي بيطلع فعلًا:

</div>

```
typo.pol:11:50: error[E004]: undefined port 'htps'
  11 | rule R1 allow tcp from terminals to payment port htps
     |                                                  ^^^^
     = help: did you mean 'https'?
summary: 1 error(s), 0 warning(s), 0 note(s)
polc: no ruleset produced
```

<div dir="rtl">

آخر سطر هو الأهم: **no ruleset produced**. مفيش ملف طلع. ده الـ fail closed.

الناتج من الخطوة دي اسمه IR، وفيه الأرقام بدل الأسماء. تعريفه في <code dir="ltr">ir.py</code>.

## الخطوة 3: analysis.py يدور على القواعد الميتة

كل قاعدة بتتحول لصندوق فيه 8 مدايات. R2 مثلًا بقت كده:

</div>

```
المصدر:     (169082946, 169082946)     = 10.20.0.66
الوجهة:     (171049226, 171049226)     = 10.50.1.10
البورت:     (443, 443)
البروتوكول: (6, 6)                      = TCP
نوع IP:     (4, 4)                      = IPv4
داخل من:    (0, 0)                      = مفيش zones
خارج إلى:   (0, 0)                      = مفيش zones
الوقت:      (0, 10079)                  = كل دقايق الأسبوع
```

<div dir="rtl">

الأرقام الكبيرة دي هي العناوين نفسها مكتوبة كرقم واحد، عشان نقدر نقارن أكبر من وأصغر من. ونفس الفكرة في كروت الشبكة: لو السياسة فيها zones، كل كارت بياخد رقم، ورقم 0 لأي كارت بره كل المناطق. والوقت كمان رقم: الأسبوع فيه 10080 دقيقة، و0 هي أول دقيقة يوم الاتنين بتوقيت UTC.

وبعدين: صندوق R2 ناقص صندوق R1 = **مفيش حاجة فاضلة**. يبقى R2 ميتة، وقرارها عكس R1، فيطلع W102:

</div>

```
shop.pol:12:6: warning[W102]: rule R2 (deny) can never match: earlier rule(s) R1 cover all of its
traffic, including R1 with the opposite action
  12 | rule R2 deny  tcp from broken    to payment port https
     |      ^^
     = help: move R2 above R1 if it is meant to win, or delete it
```

<div dir="rtl">

**نقطة تفرق في المناقشة:** بنطرح **كل** القواعد اللي فوق مع بعض، مش واحدة واحدة. ممكن قاعدتين كل واحدة فيهم تغطي نص القاعدة، ومع بعض يموتوها. الأداة اللي بتقارن اتنين اتنين بس مش هتشوف ده.

### وبعدها: الشروط

لو في السياسة سطر <code dir="ltr">expect</code>، بيتشاف في نفس الخطوة. البرنامج بياخد صندوق الشرط، ويقطعه حتت على حسب أنهي قاعدة بتقرر كل حتة. لو حتة واحدة قرارها عكس الشرط، خطأ **E026** ومفيش ملف. ده ناتج حقيقي من <code dir="ltr">examples/store_expect.pol</code> بعد ما طلعنا R300 فوق R200:

</div>

```
error[E026]: expectation GUESTS-OUT does not hold: tcp 10.60.0.0 -> 10.0.0.0:443 at mon 08:00 is allowed by rule R300
```

<div dir="rtl">

لاحظ إنه مش بيقول "مكسور" وبس. بيديك اتصال بعينه، ومعاده، والقاعدة اللي سمحت بيه.

## الخطوة 4: nftgen.py يكتب الناتج

بعد ما نقلنا R2 فوق R1، ده الجزء المهم من الملف اللي بيطلع:

</div>

```
table inet polc_shop
delete table inet polc_shop

table inet polc_shop {
	chain forward {
		type filter hook forward priority filter; policy drop;

		counter ct state vmap { invalid : drop, established : accept, related : accept } comment "polc:builtin ct-state"

		meta nfproto ipv4 ip saddr 10.20.0.66 ip daddr 10.50.1.10 meta l4proto tcp tcp dport 443 counter drop comment "polc:R2 shop_fixed.pol:11"
		meta nfproto ipv4 ip saddr 10.20.0.0/24 ip daddr 10.50.1.10 meta l4proto tcp tcp dport 443 counter accept comment "polc:R1 shop_fixed.pol:12"
	}
}
```

<div dir="rtl">

نفك السطور دي:

| المكتوب | معناه |
|---|---|
| <code dir="ltr">table inet polc_shop</code> ثم <code dir="ltr">delete table</code> | اعمل الصندوق لو مش موجود، وامسحه، وبعدين اعمله من جديد. الحركة دي بتخلي الأمر ينجح أول مرة وكل مرة، ومن غير ما يلمس أي table تانية |
| <code dir="ltr">inet</code> | يشمل IPv4 و IPv6 مع بعض |
| <code dir="ltr">hook forward</code> | قف على البوابة اللي بيعدي منها الكلام |
| <code dir="ltr">policy drop</code> | ده <code dir="ltr">default deny</code> بتاعتنا |
| <code dir="ltr">ct state vmap {...}</code> | الردود المعروفة تعدي، والغريب يترمي. ده <code dir="ltr">stateful yes</code> |
| <code dir="ltr">meta nfproto ipv4</code> | القاعدة دي لـ IPv4 |
| <code dir="ltr">ip saddr</code> / <code dir="ltr">ip daddr</code> | source address / destination address |
| <code dir="ltr">meta l4proto tcp</code> | البروتوكول TCP |
| <code dir="ltr">tcp dport 443</code> | destination port |
| <code dir="ltr">counter</code> | عد كام ظرف انطبق عليه |
| <code dir="ltr">drop</code> / <code dir="ltr">accept</code> | القرار |
| <code dir="ltr">comment "polc:R2 ..."</code> | جت منين |

لو قايمة العناوين 4 أو أكتر، بتتكتب مرة واحدة كـ <code dir="ltr">set</code> ليها اسم، وكل القواعد تشاور عليها بدل ما تتكرر.

### ولو القاعدة فيها zones أو في NAT؟

السياسة دي:

</div>

```
zone lan = eth1
zone wan = eth0
rule OUT allow tcp from lan to wan port 443
masquerade SHARE from lan out wan
```

<div dir="rtl">

بتطلع:

</div>

```
chain forward {
	iifname "eth1" oifname "eth0" meta nfproto ipv4 meta l4proto tcp tcp dport 443 counter accept comment "polc:OUT router.pol:8"
}
chain postrouting {
	iifname "eth1" oifname "eth0" meta nfproto ipv4 counter masquerade comment "polc:SHARE router.pol:9"
}
```

<div dir="rtl">

- <code dir="ltr">iifname</code> يعني input interface name: الكارت اللي الظرف **دخل** منه. و<code dir="ltr">oifname</code> الكارت اللي هيخرج منه.
- الـ NAT بيتكتب في chains لوحده: <code dir="ltr">prerouting</code> **قبل** قواعد السماح (فيه الـ dnat والـ redirect)، و<code dir="ltr">postrouting</code> **بعدها** (فيه masquerade و snat). الـ netmap بيتكتب سطرين، واحد في كل chain، عشان بيشتغل في الاتجاهين.

عشان كده القواعد دايمًا شايفة العناوين الداخلية: الـ dnat خلص قبلها، والـ masquerade لسه ما اشتغلش.

## الخطوة 5: selfcheck.py يراجع نفسه

دي أكتر حاجة بتميز المشروع. قبل ما الملف يتكتب:

1. قارئ **منفصل** بيقرا نص الـ nft اللي لسه طالع، كأنه مايعرفش السياسة.
2. بنعمل ظروف تجريبية على الحدود: أول عنوان في كل شبكة، آخر عنوان، واللي قبله وبعده، وأطراف كل بورت. في مثال المحل ده طلعوا **690 ظرف**.
3. كل ظرف بنسأل عليه الاتنين: السياسة بتقول إيه؟ والنص الناتج بيقول إيه؟
4. لو اختلفوا في ظرف واحد: خطأ **E900** ومفيش ملف.

**ليه عملناها؟** لأننا لقينا أداة مشهورة (Capirca 2.0.9 اللي أصلها Google) كانت بتنسى تكتب البورت، فقاعدة "HTTPS بس" طلعت بتسمح بكل بورتات TCP. وأمر الفحص <code dir="ltr">nft -c</code> قال على الملف تمام، لأن **شكله** سليم. الغلط كان في **المعنى**.

## الخطوة 6: التطبيق الآمن على Linux (live.py)

<code dir="ltr">polc apply</code> بيعمل كده بالترتيب:

1. يرفض يشتغل على فايروول الجهاز الأساسي إلا لو كتبت <code dir="ltr">--allow-host</code> بنفسك.
2. ياخد نسخة من القواعد القديمة.
3. **يشغل الـ watchdog الأول**، وبعدين يحط القواعد الجديدة.
4. يقرا القواعد من الـ kernel تاني ويتأكد إنها هي هي.
5. يستنى تأكيد (60 ثانية في العادي). ما جاش؟ يرجع القديم.

جربناها كده: حطينا <code dir="ltr">shop</code> وأكدنا، وبعدها حطينا نسخة تانية **وما أكدناش** وسبناها 3.5 ثانية:

</div>

```
polc: loaded table inet polc_shop (2 policy rules)
polc: verified: the kernel's copy of the table gives the policy's decision on every boundary probe
polc: run `polc confirm shop` within 2s to keep this ruleset; otherwise the previous one is restored automatically
...
polc: live table matches the policy        ◄── رجعت القديمة لوحدها
```

<div dir="rtl">

## التركيب على جهاز بعيد (deploy.py)

<code dir="ltr">polc install shop.pol --to root@gateway</code> بيعمل كده:

1. يسأل كل جهاز: إنت موجود، والملف مقبول عندك؟ لو واحد قال لأ، مفيش أي جهاز بيتغير.
2. الجهاز **يشغل العداد الأول**، وبعدين يحمل القواعد.
3. البرنامج يفتح اتصال SSH **جديد** ويقول "أكد".
4. لو القواعد الجديدة قفلت علينا، الاتصال ده مش هيوصل، والعداد يرجع القديم لوحده.

**ليه اتصال جديد؟** الاتصال القديم بيعدي لأنه مفتوح من قبل القواعد (stateful). فلو أكدنا منه، هنفتكر إن كل حاجة تمام وإحنا مقفول علينا. جربنا الحالة دي بجد: قفلنا على نفسنا، والقديم رجع لوحده.

الجهاز التاني مش محتاج Python ولا برنامجنا. محتاج <code dir="ltr">sh</code> و <code dir="ltr">nft</code> بس.

## الأوامر اللي بتجاوب على أسئلة

**ليه الاتصال ده مسموح؟** (<code dir="ltr">explain</code>، وده اللي ورا صفحة Test a connection):

</div>

```
tcp 10.20.0.66 -> 10.50.1.10:443 => allow (by R1)
  R1       MATCH -> allow  (first match decides)  [shop.pol:11]
  R2       would match (deny) but is not reached: R1 decided first  [shop.pol:12]
```

<div dir="rtl">

**لو عدلت، إيه اللي هيتغير؟** (<code dir="ltr">diff</code>، وده اللي ورا صفحة Compare versions):

</div>

```
reachability changes: 1
  CHANGED  allow by R1 (shop.pol:11)  ->  deny by R2 (shop_fixed.pol:11)
           traffic: tcp src 10.20.0.66/32 -> dst 10.50.1.10/32 port 443
```

<div dir="rtl">

لاحظ إنه مش بيقارن نصوص. بيقارن **النتيجة**. لو غيرت الترتيب والنتيجة واحدة، هيقولك مفيش فرق.

**أنهي قواعد محدش بيستخدمها؟** (<code dir="ltr">hits</code>): كل قاعدة في الـ kernel جنبها عداد. الأمر بيقراه ويعرض كل قاعدة اشتغلت كام مرة. <code dir="ltr">--unused</code> بيعرض اللي ما اشتغلتش خالص.

## خريطة الملفات

| الملف | شغلته في جملة |
|---|---|
| <code dir="ltr">parser.py</code> | يفهم شكل السطور |
| <code dir="ltr">validate.py</code> | يتأكد من المعنى ويحول الأسماء لأرقام |
| <code dir="ltr">ir.py</code> | تعريف شكل البيانات جوه البرنامج |
| <code dir="ltr">analysis.py</code> | القواعد الميتة والمتداخلة، والقواعد الخطر |
| <code dir="ltr">nftgen.py</code> | يكتب ملف nftables |
| <code dir="ltr">selfcheck.py</code> | يراجع الملف قبل ما يطلع |
| <code dir="ltr">compiler.py</code> | يمشي الخطوات دي بالترتيب |
| <code dir="ltr">diagnostics.py</code> | شكل رسايل الأخطاء |
| <code dir="ltr">evaluator.py</code> | يقرر لظرف واحد: مسموح ولا لأ، وليه |
| <code dir="ltr">fastmatch.py</code> | فهرس يسرع البحث عن أول قاعدة تنطبق |
| <code dir="ltr">diff.py</code> | فرق النتيجة بين نسختين |
| <code dir="ltr">query.py</code> | يدور: في اتصال بالشكل ده مسموح؟ وبيثبت شروط <code dir="ltr">expect</code> |
| <code dir="ltr">services.py</code> | أسماء البورتات المشهورة |
| <code dir="ltr">importer.py</code> | ينقل سياسات من Capirca و Aerleon |
| <code dir="ltr">live.py</code> | apply و confirm و rollback و verify-live |
| <code dir="ltr">deploy.py</code> | script و install: التركيب على جهاز تاني بـ SSH |
| <code dir="ltr">files.py</code> | يقرا الملفات اللي السياسة بتشاور عليها (include و file) من فولدرها بس |
| <code dir="ltr">names.py</code> | where و rename و resolve |
| <code dir="ltr">iptables.py</code> | يحول قواعد iptables قديمة لسياسة |
| <code dir="ltr">vendors/</code> | يقرا رولز FortiGate و Palo Alto و Huawei و Cisco ASA |
| <code dir="ltr">foreign.py</code> | يفهم الـ tables التانية على الجهاز (audit) |
| <code dir="ltr">doctor.py</code> | يقولك إيه اللي هيشتغل على جهازك |
| <code dir="ltr">cli.py</code> | الأوامر |
| <code dir="ltr">gui/server.py</code> | السيرفر المحلي للواجهة |
| <code dir="ltr">gui/model.py</code> | جدول "مين يوصل لإيه" وأزرار الإصلاح |
| <code dir="ltr">gui/app.js</code> و <code dir="ltr">app.css</code> و <code dir="ltr">index.html</code> | الصفحة نفسها |

## الواجهة شغالة إزاي

1. <code dir="ltr">START_POLC.bat</code> بيشغل <code dir="ltr">python -m polc gui</code>.
2. Python بيفتح سيرفر صغير على <code dir="ltr">127.0.0.1</code> ويفتح المتصفح. لو البرنامج شغال أصلًا بيفتح نفس الصفحة، ولو اللي شغال نسخة قبل التحديث بيقفلها وياخد مكانها على نفس العنوان. السبب: المتصفح بيحفظ شغلك لكل عنوان ومنفذ لوحده، فنسخة تانية على منفذ تاني كانت هتبان فاضية.
3. كل ما تعدل حاجة، بالماوس أو بالكتابة، **النص** هو اللي بيتغير.
4. النص يتبعت للسيرفر، نفس الـ compiler يشتغل عليه، والصفحة تترسم من الرد.

**فكرة مهمة:** النص هو المصدر الوحيد للحقيقة. الواجهة ما بتقررش أي حاجة بنفسها، فمستحيل الرسمة تقول حاجة والملف يقول حاجة تانية.

**أزرار الإصلاح:** لما يقترح "Move R2 above R1"، البرنامج بيكون جرب الإصلاح فعلًا وعمل compile للنتيجة، وما بيعرضش الزرار إلا لو المشكلة راحت ومظهرش خطأ جديد.

</div>
