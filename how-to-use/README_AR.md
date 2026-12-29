<div dir="rtl">

# إزاي تستخدم FireScribe

[English version](README.md)

## 1. بيعمل إيه؟

بتكتب أو ترسم **مين يقدر يوصل لإيه**، وهو يطلعلك ملف قواعد جاهز للفايروول اللي جوه Linux (اسمه nftables).

مثال: "ماكينات الدفع تقدر توصل لسيرفر الدفع على HTTPS، والماكينة العطلانة لا، وأي حاجة تانية ممنوعة".

وبيعمل كمان:
- بيحذرك لو في قاعدة عمرها ما هتشتغل.
- بيجاوبك: "الجهاز ده يقدر يوصل هناك؟" ويوريك أنهي قاعدة قررت.
- بيوريك إيه اللي هيتغير لو عدلت حاجة.
- بيراجع الملف اللي طلعه قبل ما يديهولك.

## 2. بيشتغل إزاي؟ (باختصار)

1. بيقرا السياسة ويفهمها.
2. بيدور على الأخطاء والقواعد الميتة.
3. بيكتب ملف القواعد.
4. بيقرا الملف من أول وجديد ويقارنه بالسياسة. لو مش زي بعض، مش هيديك ملف.

الشرح الكامل في [how-we-make](../how-we-make/README.md).

## 3. تشغيله على ويندوز

1. نزل Python من [python.org/downloads](https://www.python.org/downloads/) (3.10 أو أحدث). في أول شاشة علم على **Add python.exe to PATH**. لو عندك Python خلاص، عدي الخطوة دي.
2. افتح فولدر المشروع.
3. دوس مرتين على **<code dir="ltr">START_POLC.bat</code>**.
4. هتفتح شاشة سودا، وبعدها المتصفح لوحده على البرنامج.
5. سيب الشاشة السودا مفتوحة طول ما إنت شغال. لما تقفلها البرنامج بيقفل.
6. عايز أيقونة على سطح المكتب؟ دوس مرتين على **<code dir="ltr">ADD_DESKTOP_ICON.bat</code>** مرة واحدة. بعد كده الأيقونة هي اللي بتشغل البرنامج.

- لو دوست على الأيقونة والبرنامج شغال أصلًا، هتفتحلك نفس الصفحة.
- بعد أي تحديث، دوس على الأيقونة تاني: النسخة الجديدة بتاخد مكان القديمة، وشغلك بيفضل في الصفحة.
- لو نقلت فولدر المشروع، شغل <code dir="ltr">ADD_DESKTOP_ICON.bat</code> تاني.
- شغلك محفوظ في المتصفح ده بس. دوس **حفظ القواعد** (Save rules) عشان يبقى معاك ملف.

مش محتاج إنترنت بعد كده، ومفيش حاجة بتتبعت بره جهازك.

**على Linux أو macOS:** افتح terminal في الفولدر واكتب:

</div>

```
python3 -m polc gui
```

<div dir="rtl">

## 4. تجربة أول مرة (5 دقايق، اعملها بإيدك)

1. دوس **New** واختار **Small shop**. المثال ده فيه غلطة مقصودة.
2. بص على الرسمة: R1 بتسمح لماكينات الدفع، وR2 تحتها بتمنع الماكينة العطلانة. في تحذير على R2.
3. جرب من الرسمة نفسها: دوس على **broken** اللي على الشمال، وبعدها **payment** اللي على اليمين. النتيجة **مسموح**! مع إن في قاعدة بتمنعه.
4. ليه؟ الفايروول بيقرا من فوق، وR1 انطبقت الأول، فما وصلش لـ R2.
5. ارجع لـ **Rules** واسحب R2 فوق R1 (أو استخدم السهم اللي عليها).
6. التحذير اختفى. وبص تحت الرسمة: نفس التجربة اتعادت لوحدها وبقى **ممنوع**.
7. دوس **Download firewall file**. هيفتحلك شباك صغير يقولك الملف ده إيه وبيشتغل فين.

كده فهمت أهم فكرة في المشروع كله.

![شاشة القواعد: تجربة من الرسمة، والنتيجة تحتها](../docs/img/gui-rules.png)

### أكتب الرولز فين؟

دوس **Write as text** (اكتبها كنص) فوق الرسمة. ده مربع كتابة عادي، اكتب فيه أو الزق رولز كنت حافظها. الرسمة والنص نفس الرولز، وأي تعديل في واحد بيظهر في التاني.

![نفس الرولز مكتوبة، وجنبها مربع Check](../docs/img/gui-text.png)

### يعني إيه Check؟

البرنامج بيفحص لوحده بعد كل تعديل. وزرار **Check now** (افحص الآن) بيفحص في ساعتها. بيدور على:

- غلطات في الأسماء والعناوين والبورتات.
- رولز عمرها ما هتشتغل، عشان في واحدة فوقها بتقرر قبلها.
- شروطك إنت.
- رولز فاتحة حاجة خطر لكل الناس.
- أي فرق بين اللي كتبته وملف الفايروول. بيقرا الملف من أول وجديد ويقارنه بالرولز بتاعتك.

لو قالك "مفيش أخطاء"، ده مش معناه إن الرولز هي اللي إنت عايزها. دي إنت بس اللي تعرفها، فجرب كام اتصال.

### إيه الملف اللي بنزله؟

- **Download firewall file** بينزل ملف <code dir="ltr">.nft</code>: الرولز بتاعتك بلغة nftables، الفايروول اللي جوه Linux. على ويندوز ما بيعملش حاجة. الرولز بتشتغل بجد لما جهاز Linux يحمل الملف (جزء 8 تحت).
- **Save rules** بينزل ملف <code dir="ltr">.pol</code>: الرولز زي ما كتبتها، عشان تفتحها هنا تاني.

## 5. الشاشات

| الشاشة | بتعمل فيها إيه |
|---|---|
| **Rules** | تضيف وتعدل وترتب القواعد. وتجربها. **Drawing** رسم، و**Write as text** كتابة. تحتها أسماء الشبكات والخدمات |
| **Who reaches what** | جدول: كل شبكة تقدر توصل لإيه |
| **Test a connection** | تجرب اتصال واحد وتشوف مين قرر وليه |
| **Compare versions** | تقارن نسخة قديمة بجديدة: إيه اللي اتفتح وإيه اللي اتقفل |
| **Firewall file** | الملف النهائي، وكل سطر جنبه القاعدة اللي جه منها |
| **Learn the words** | شرح الكلمات |

![تجربة اتصال](../docs/img/gui-test.png)

![الواجهة بالعربي](../docs/img/gui-arabic.png)

### كل زرار بيعمل إيه

| بالعربي | بالإنجليزي | بيعمل إيه |
|---|---|---|
| **جديد** | New | تبدأ من مثال جاهز أو من الصفر. Undo بيرجع القديم |
| **فتح** | Open | تفتح ملف <code dir="ltr">.pol</code> كنت حافظه |
| **استيراد** | Import | تجيب رولز من فايروول تاني |
| **حفظ القواعد** | Save rules | تحفظ رولزك في ملف <code dir="ltr">.pol</code> |
| **تنزيل ملف الجدار الناري** | Download firewall file | الملف النهائي <code dir="ltr">.nft</code>. بيبقى مقفول طول ما في خطأ |
| **سهمين تراجع وإعادة** | Undo and Redo arrows | ترجع تعديل أو تعيده. زي Ctrl+Z و Ctrl+Y |
| **English / العربية** | العربية / English | تقلب لغة الصفحة |
| **القمر** | Moon | صفحة فاتحة أو غامقة |
| **الكلمة اللي جنب اسم السياسة** | The word beside the policy name | الحالة: سليم، أو فيه تحذير، أو فيه خطأ. دوس عليها توديك للتفاصيل |
| **رسم / اكتبها كنص** | Drawing / Write as text | شكلين لنفس الرولز |
| **أضف قاعدة** | Add rule | بيفتح شباك: اسمح أو امنع أو ارفض، من مين، لمين، أنهي خدمة |
| **أضف شبكة / خدمة / منطقة / مواعيد** | Add network / service / zone / hours | تدي اسم لعناوين، أو بورتات، أو كروت شبكة، أو مواعيد |
| **أضف ترجمة عناوين** | Add address translation | الـ NAT، مشروح تحت |
| **النقط والأسهم والقلم والسلة على القاعدة** | Dots, arrows, pencil and bin on a rule | تسحبها، تطلعها وتنزلها، تعدلها، تمسحها |
| **غيّره إلى سماح / إلى منع** | Change to allow / Change to block | اللي بيحصل لأي حاجة مفيش قاعدة بتذكرها. سيبها على منع |
| **أضف شرطًا** | Add condition | تكتب حاجة لازم تفضل صح على طول |
| **افحص الآن** | Check now | يفحص في ساعتها |
| **زرار تحت المشكلة** | A button under a problem | إصلاح البرنامج جربه قبل ما يعرضه، ومكتوب بيغير إيه |
| **أرسل** | Send it | في صفحة جرّب اتصالًا: يجاوبك على الاتصال اللي كتبته |
| **اجعل هذه النتيجة شرطًا دائمًا** | Make sure it stays this way | يحول الإجابة اللي طلعت لشرط |
| **قارن بما بدأت به** | Compare with where I started | تعديلاتك فتحت إيه وقفلت إيه |
| **افتح ملف .pol قديمًا** | Open an old .pol file | تقارن بنسخة محفوظة |
| **اجعل قواعدي الحالية نقطة البداية الجديدة** | Use my current rules as the new starting point | المقارنات الجاية تبدأ من هنا |
| **نسخ** | Copy | تنسخ ملف الفايروول كنص |
| **تنزيل السكربت** | Download script | نفس الرولز في سكريبت لجهاز مفيهوش FireScribe |

### النتيجة معناها إيه

| بالعربي | بالإنجليزي | معناها |
|---|---|---|
| **سليم** | Checked | مفيش غلطات، والملف بيعمل اللي كتبته |
| **تحذير** | warning | الملف بيطلع، بس غالبًا في حاجة مش قصدك، زي قاعدة عمرها ما هتشتغل |
| **خطأ** | error | مفيش ملف لحد ما تصلحه |
| **مسموح** | Allowed | الاتصال بيعدي، ومكتوب أنهي قاعدة قررت |
| **ممنوع** | Blocked | بيترمي في صمت |
| **مرفوض** | Refused | ممنوع، والراسل بيتقاله على طول |
| **لا يمكن التأكد** | Can't be sure | قاعدة مستوردة لسه ماحسمتهاش ممكن تقرر ده |
| **صحيح / مكسور (على شرط)** | True / Broken (on a condition) | الشرط صح لكل الاتصالات / في اتصال واحد على الأقل بيكسره، ومكتوب قدامك |
| **لون كامل / خط متقطع (في الجدول)** | solid / dashed (in the table) | كل عناوين الصف تقدر / بعضهم بس، أو في مواعيد معينة |

حاجات تفيدك:
- زرار **العربية** فوق بيقلب الصفحة كلها عربي، ومن اليمين للشمال. **English** بيرجعها. أسماء الشبكات والقواعد ونص السياسة بيفضلوا زي ما كتبتهم.
- **Undo** بيرجع أي تعديل.
- البرنامج فاكر شغلك في نفس المتصفح، بس احفظ نسخة بـ **Save rules**. الملف بيطلع بامتداد <code dir="ltr">.pol</code>.
- لو في خطأ، غالبًا هتلاقي زرار إصلاح جنبه. الإصلاح متجرب قبل ما يظهرلك.

## 6. لو عايز تكتب السياسة بإيدك

</div>

```
policy    shop
direction forward
default   deny
stateful  yes

net terminals   = 10.20.0.0/24
net payment     = 10.50.1.10
port https      = 443

rule R1 allow tcp from terminals to payment port https
```

<div dir="rtl">

- <code dir="ltr">net</code> اسم لعنوان أو شبكة، و<code dir="ltr">port</code> اسم لبورت.
- القاعدة بتتقري كجملة: اسم، قرار، بروتوكول، من، إلى، بورت.
- الترتيب مهم: أول قاعدة تنطبق هي اللي بتقرر.
- أي حاجة بعد <code dir="ltr">#</code> تعليق.

### الشروط: حاجات لازم تفضل صح

القاعدة بتقول اعمل إيه. الشرط بيقول إيه اللي لازم يفضل صح مهما عدلت بعد كده. جربها:

1. دوس **New** واختار **Office with guest Wi-Fi**. تحت القواعد هتلاقي **Must always be true** (شروط يجب أن تبقى صحيحة)، وفيها شرطين عليهم **True** (صحيح).
2. دوس على القلم اللي على قاعدة **GUEST-X**، واختار **Allow**، ودوس **Save rule**.
3. الشرط **GUESTS-OUT** هيبقى **Broken** (مكسور). مربع الفحص هيوريك اتصال بيكسره، وزرار التحميل هيتقفل.
4. دوس **Undo**. كله رجع **True**.

عايز تزود شرط؟ دوس **Add condition**. أو جرب اتصال، وبعدها دوس **Make sure it stays this way**. وفي النص بيتكتب زي القاعدة:

</div>

```
expect GUESTS-OUT deny all from guests to file_server, printers
```

<div dir="rtl">

الشرط مابيفتحش وما بيقفلش حاجة. والبرنامج بيراجعه على **كل** الاتصالات الممكنة، مش على كام مثال.

![الشروط تحت القواعد: واحد منهم مكسور، ومكتوب الاتصال اللي كسره](../docs/img/gui-expect.png)

### تحمي الجهاز نفسه

<code dir="ltr">direction forward</code> للـ gateway، يعني الكلام اللي بيعدي **من خلال** الجهاز. لو عندك سيرفر واحد وعايز تحميه هو، دوس **New** واختار **Protect one server**. السياسة هتبقى <code dir="ltr">direction input</code>، وكلمة <code dir="ltr">self</code> معناها "الجهاز ده":

</div>

```
rule R20 allow tcp from admins to self port ssh
```

<div dir="rtl">

ولو نسيت تسمح لحد يدخل بـ SSH، البرنامج هيحذرك قبل ما تقفل على نفسك.

### راوتر بمناطق (zones)

لو الـ gateway فيه كذا كارت شبكة، دوس **New** واختار **Router with zones**. المنطقة اسم لكارت أو أكتر:

</div>

```
zone lan   = eth1
zone guest = wlan0
zone wan   = eth0

rule OUT allow tcp from lan, guest to wan port 443
```

<div dir="rtl">

- أسماء الكروت على جهازك بتطلع من أمر <code dir="ltr">ip link</code> على Linux. غيرها من لوحة **Zones**.
- <code dir="ltr">from pos in lan</code> معناها العنوان ده **و**داخل من المنطقة دي.
- في **Test a connection** هتلاقي خانتين زيادة: داخل من فين، وخارج لفين.

![راوتر بمناطق](../docs/img/gui-router.png)

### ترجمة العناوين (NAT)

زرار **Add address translation** فيه الاختيارات دي:

| عايز إيه | بيتكتب إيه |
|---|---|
| كل الأجهزة تخرج بعنوان الراوتر | <code dir="ltr">masquerade SHARE from lan out wan</code> |
| أجهزة تخرج بعنوان ثابت | <code dir="ltr">snat FIXED from pos out wan to 203.0.113.6</code> |
| بورت من الإنترنت يدخل لجهاز جوه | <code dir="ltr">dnat SITE tcp to public_ip port 443 in wan -&gt; web_server</code> |
| نفس الكلام، بس كذا سيرفر بالدور | <code dir="ltr">dnat SITE tcp to public_ip port 443 in wan -&gt; web1, web2</code> |
| كل جهاز في الشبكة ليه عنوان عام خاص بيه | <code dir="ltr">netmap CAMS from cameras out wan to 198.51.100.16/28</code> |
| الجهاز نفسه يرد على بورت من بورت تاني (بيظهر بس في سياسة بتحمي الجهاز نفسه) | <code dir="ltr">redirect WEB tcp to self port 80 -&gt; port 8080</code> |

فتح البورت والـ redirect محتاجين معاهم قاعدة سماح، مكتوبة بالعنوان والبورت اللي **جوه**. لو نسيتها البرنامج هيحذرك.

عايز الأجهزة اللي جوه تستخدم العنوان العام كمان؟ سيب خانة "Arriving through" فاضية، وزود السطر ده: <code dir="ltr">masquerade HAIR from lan_net out lan</code>

### حدود ومواعيد واستثناءات

دوس **New** واختار **Opening hours and limits**، هتلاقيهم كلهم في مثال واحد. وفي أي قاعدة هتلاقيهم تحت **More options**:

| عايز إيه | بيتكتب إيه |
|---|---|
| تمنع وترد "ممنوع" على طول | <code dir="ltr">reject</code> بدل <code dir="ltr">deny</code> |
| 6 اتصالات جديدة في الدقيقة لكل جهاز | <code dir="ltr">limit 6/minute each</code> |
| 20 اتصال مفتوح لكل جهاز | <code dir="ltr">connections 20 each</code> |
| وقت ما المحل فاتح بس | <code dir="ltr">during open</code> ومعاها <code dir="ltr">time open = daily 09:00-23:00</code> |
| كل الناس ما عدا مجموعة | <code dir="ltr">from not guests</code> |

المواعيد محتاجة توقيتك: <code dir="ltr">timezone Africa/Cairo</code>. البرنامج بيحسب الفرق لوحده، وبيقولك اليوم اللي الساعة هتتغير فيه. في اليوم ده طلع الملف وحمله تاني. (ممكن كمان تكتبها بالرقم: <code dir="ltr">timezone utc+2</code>.)

![مثال المواعيد والحدود](../docs/img/gui-options.png)

### تجيب رولز من فايروول تاني

البرنامج بيقرا رولز **Fortinet FortiGate** و **Palo Alto** و **Huawei USG** و **Cisco ASA** و **Linux iptables**.

1. على الفايروول القديم اطبع الرولز. الأوامر دي بتعرض بس، مابتغيرش حاجة:

| الفايروول | الأمر |
|---|---|
| FortiGate | <code dir="ltr">show</code> |
| Palo Alto | <code dir="ltr">set cli config-output-format set</code> وبعده <code dir="ltr">configure</code> وبعده <code dir="ltr">show</code> |
| Huawei USG | <code dir="ltr">display current-configuration</code> |
| Cisco ASA | <code dir="ltr">show running-config</code> |
| Linux iptables | <code dir="ltr">iptables-save</code> |

2. دوس **Import**، والزق الكلام، ودوس **Read the rules**. أو **Open a file** لو معاك ملف.
3. هتشوف كل قاعدة قديمة حصل فيها إيه: اتحولت، أو اتسابت (مثلًا كانت مقفولة)، أو **مش مؤكدة**.
4. دوس **Use these rules**، وجرب الاتصالات زي أي رولز كاتبها بإيدك.

مش معاك فايروول من دول؟ جرب الأربع ملفات الصغيرة في <code dir="ltr">examples/other-firewalls</code>.

**مش مؤكدة (Not sure)** معناها إن القاعدة القديمة معتمدة على حاجة مانقدرش نكتبها بالظبط: تطبيق، أو مستخدم، أو اسم موقع، أو مواعيد. البرنامج مابيخمنش. أي اتصال ممكن القاعدة دي تقرره، الإجابة عليه **Can't be sure**. ومفيش ملف فايروول بيطلع لحد ما تحسمها بنفسك.

![رولز من FortiGate وحصل في كل واحدة إيه](../docs/img/gui-import.png)

**اللي النتيجة مابتقولهوش:** الـ antivirus وفلترة المواقع، والـ VPN، والـ routing، وترجمة العناوين، والترافيك الرايح للفايروول القديم نفسه. القراءة معمولة من المستندات الرسمية المنشورة، و**ما اتقارنتش بجهاز حقيقي**، فالإجابات المهمة راجعها على جهازك. والبرنامج مابيكتبش رولز بصيغة الأجهزة دي.

في iptables لو قاعدة ماينفعش تتحول بالظبط، القراءة بتقف وبتقولك رقم السطر.

أمثلة أكتر في فولدر <code dir="ltr">examples</code>، وكل الأوامر في [docs/REFERENCE.md](../docs/REFERENCE.md).

## 7. من سطر الأوامر

على ويندوز اكتب <code dir="ltr">py</code> بدل <code dir="ltr">python3</code>. افتح PowerShell في فولدر المشروع:

</div>

```
py -m polc check examples/pos_payments.pol
py -m polc compile examples/pos_payments.pol -o shop.nft
py -m polc explain examples/pos_payments.pol --src 10.20.0.15 --dst 10.50.1.10 --dport 443
py -m polc diff examples/pos_payments.pol examples/pos_payments_v2.pol
```

<div dir="rtl">

بالترتيب: افحص، طلع الملف، اشرح اتصال، قارن نسختين.

## 8. تحميل القواعد على الفايروول

دي الخطوة الوحيدة اللي محتاجة **Linux**، لأن nftables جزء منه. اعملها على جهاز تجارب الأول.

الطريقة الآمنة:

1. انقل فولدر المشروع وملف السياسة على الـ gateway.
2. حمل القواعد. هترجع لوحدها بعد 60 ثانية لو ما أكدتش:

</div>

```
sudo python3 -m polc apply shop.pol --allow-host
```

<div dir="rtl">

3. من شاشة تانية، اتأكد إنك لسه عارف تدخل على الجهاز وإن الشبكة شغالة.
4. لو تمام أكد. الكلمة الأخيرة هي اسم السياسة (السطر الأول في الملف):

</div>

```
sudo python3 -m polc confirm shop --allow-host
```

<div dir="rtl">

5. لو مش تمام، ما تعملش حاجة. القديم هيرجع لوحده.

القواعد اللي اتحملت بتروح بعد restart للجهاز. عشان تفضل، استخدم <code dir="ltr">--at-boot</code> اللي تحت، أو ضيف الملف لإعدادات nftables بتاعة النظام (غالبًا <code dir="ltr">/etc/nftables.conf</code>).

### على جهاز تاني بـ SSH

1. اتأكد الأول من غير ما تغير حاجة:

</div>

```
py -m polc install shop.pol --to root@gateway --dry-run
```

<div dir="rtl">

2. ركب القواعد، وخليها ترجع بعد أي restart:

</div>

```
py -m polc install shop.pol --to root@gateway --at-boot
```

<div dir="rtl">

3. لو القواعد قفلت عليك، الجهاز هيرجع القديم لوحده بعد 60 ثانية.
4. بعد كام يوم، شوف القواعد اللي محدش بيستخدمها:

</div>

```
py -m polc hits shop.pol --unused --on root@gateway
```

<div dir="rtl">

الجهاز التاني محتاج nftables و SSH بس، مش محتاج Python. غير <code dir="ltr">root@gateway</code> لاسم المستخدم وعنوان جهازك.

## 9. مشاكل ممكن تقابلك

| المشكلة | الحل |
|---|---|
| "needs Python 3.10 or newer" | نزل Python وعلم على Add to PATH، وافتح الملف تاني |
| المتصفح ما فتحش | العنوان مكتوب في الشاشة السودا، انسخه في المتصفح |
| الأيقونة مش بتفتح حاجة، أو شكلها أبيض | الفولدر اتنقل. شغل <code dir="ltr">ADD_DESKTOP_ICON.bat</code> من مكانه الجديد |
| الصفحة وقفت عن الرد | الشاشة السودا اتقفلت. شغل <code dir="ltr">START_POLC.bat</code> تاني |
| زرار التحميل مقفول | في خطأ في السياسة، صلحه الأول |
| سمحت باتصال ولسه ممنوع على الجهاز الحقيقي | ممكن فايروول تاني على نفس الجهاز بيمنعه: <code dir="ltr">sudo python3 -m polc audit shop.pol</code> |
| <code dir="ltr">nft</code> بيقول <code dir="ltr">Could not process rule: No such file or directory</code> | جزء ناقص في نظام الراوتر، ومفيش حاجة اتحملت. على OpenWrt شيل <code dir="ltr">connections N</code> أو <code dir="ltr">log_group</code>، أو ركب الجزء <code dir="ltr">nft_connlimit</code> أو <code dir="ltr">nfnetlink_log</code> |

### رسايل عن الرولز بتاعتك

كل رسالة مكتوب فيها رقم السطر. أشهرهم:

| الرسالة | الحل |
|---|---|
| undefined net 'x' (E004) | الاسم ملوش عنوان. وافق على التصحيح، أو دوس أضف شبكة |
| host bits set, such as 10.0.0.5/24 (E006) | اكتب عنوان الشبكة: 10.0.0.0/24، أو 10.0.0.5 لجهاز واحد |
| needs family dual (E008) | كتبت عنوان IPv6. زود سطر <code dir="ltr">family dual</code> |
| duplicate rule name (E010) | سطرين بنفس الاسم. غير واحد |
| hours need a time zone (E022) | زود <code dir="ltr">timezone Africa/Cairo</code> أو مدينتك |
| this is not a time zone polc knows (E022) | راجع كتابة الاسم، زي <code dir="ltr">Africa/Cairo</code> أو <code dir="ltr">Asia/Riyadh</code>. أو اكتب <code dir="ltr">timezone utc+2</code> |
| expectation does not hold (E026) | تعديل كسر شرط من شروطك. ارجع فيه، أو غير الشرط لو مابقتش عايزه |
| rule can never match (W101, W102) | قاعدة فوقها بتقرر قبلها. طلعها فوق أو امسحها |
| nobody can reach SSH (W402) | ممكن تقفل على نفسك. اسمح لعنوانك على <code dir="ltr">self port 22</code> |
| a port forward nobody is allowed to use (W401) | زود قاعدة سماح بالعنوان والبورت اللي جوه |
| clocks change on a date (N503) | طلع الملف وحمله تاني في اليوم ده |
| opens a service to everyone (N602) | اكتب العناوين اللي محتاجاها بدل <code dir="ltr">any</code> |

</div>
