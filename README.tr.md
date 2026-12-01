<p align="center"><a href="README.md">English</a> · <a href="README.zh-CN.md">简体中文</a> · <b>Türkçe</b> · <a href="README.ar.md">العربية</a></p>
<p align="center">Video eğitimleri: <a href="https://www.youtube.com/@pwfauth">youtube.com/@pwfauth</a></p>

# Node.js için PWF Auth

## Bu güvenlik sürümünü hemen yükleyin

1.2.0, sunucunun önceki imza anahtarını sabitler (pinning) ve mevcut sunucuyla iletişim kuramaz: her yanıt `PwfSecurityError` ("Missing or invalid server signature") hatasıyla başarısız olur. 1.3.0 mevcut anahtarı sabitler ve her Windows bilgisayarda aynı makine kimliğini okur (aşağıda, Donanım kimliği bölümünde). 1.4.0, Python ve .NET istemcilerinde olanları ekler: adı engelleyen ağlarda `https://pwfauth.net`, Support ID, kullanıcı değişkenleri, eklentiler ve korumalı dosyalar. 1.5.0, imzalı yanıtların ikinci sürümünü (PWF-REPLY-V2) doğrular; bu sürüm sorgu dizesini, `Authorization` başlığını ve uygulama gizli anahtarını da kapsar. 1.5.1, sunucunun gönderdiği her yanıttan büyük olan bir yanıtı reddeder ve tanımadığı bir heartbeat hatası artık oturumu açık tutmaz. 1.5.1 sürümünün npm kayıt defterinde yayımlanması henüz bekliyor, bu yüzden düz bir `npm install pwfauth` komutu hâlâ eski bir sürümü yükleyebilir. Resmî GitHub paketini yükleyin ve oluşturulan lockfile dosyasını saklayın:

```sh
npm install https://github.com/pwfauth/pwfauth-node/releases/download/v1.5.1/pwfauth-1.5.1.tgz
```

Paketin SHA-256 değeri: `49ef3a12cf71847ab0ae363c6264357d1d5628bc897f18d5b071fff8a83b34ff`


## Sunucu kimlik doğrulama güncellemesi

Hata ve saat düzeltme yanıtları dahil tüm yanıtlar, sabitlenmiş (pinned) PWFAuth açık anahtarıyla doğrulanan geçerli bir RSA-SHA256 imzası taşımalıdır. İmzalama için kullanılan özel anahtar sunucuda kalır. Uygulama gizli anahtarını (app secret) bilmek bu imzayı taklit etmeye yetmez. Her seferinde yeni üretilen rastgele bir nonce, her yanıtı kendi isteğine, metoduna, yoluna, sorgu dizesine (query string), `Authorization` başlığına, uygulama gizli anahtarına, HTTP durum koduna ve gövdenin birebir baytlarına bağlar (PWF-REPLY-V2, 1.5.0 sürümünden beri). Lisans anahtarını değiştiren, isteği başka bir uygulamaya gönderen veya sorgu dizesi ekleyen bir proxy, SDK'nın reddettiği bir yanıt alır

SDK yalnızca `https://pwfauth.com` adresini kabul eder. Varsayılan aktarım katmanı TLS sertifikalarını doğrular ve yönlendirmeleri reddeder. Eksik veya geçersiz imzalar, JSON ayrıştırma ya da zarfın şifresini çözme adımından önce güvenli biçimde başarısız olur (fail closed); imzasız proxy/CDN hataları güvenlik hatası sayılır. Eski imzasız protokole geri dönüş yoktur. İstemcilerden önce sunucuyu güncelleyin. Uygulamalar bir güvenlik veya aktarım hatasından sonra hiçbir işlevin kilidini açmamalıdır

Bu önlem sunucu taklidine karşıdır. İstemci makinesini kontrol eden bir saldırganın uygulamanın kendisini değiştirmesini engellemez. Değerli işlemlerin asıl kararını sunucuda tutun ve gerçek uygulama gizli anahtarlarını herkese açık depolara koymayın


[PWF Auth](https://pwfauth.com) için resmî istemci: lisans anahtarları, kullanıcı hesapları, donanım kimliği (HWID) bağlama, sunucu tarafında uzaktan durdurma (kill switch) içeren şifreli oturumlar, cihazı kendi kendine taşıma, lisans anahtarlarıyla çalışan hesaplar, ücretsiz denemeler, uzak içerik ve OTA güncelleme kontrolleri

```bash
npm install pwfauth
```

Node 18+ gerekir. Hiçbir bağımlılığı yoktur: çalışma ortamının kendi `fetch` ve `crypto` modülleri üzerine kuruludur. TypeScript tanımlarıyla birlikte gelir

> **Yalnızca sunucu tarafında kullanın.** Uygulama gizli anahtarı asla bir tarayıcıya ulaşmamalıdır. Bu anahtara sahip olan herkes API'yi sizin uygulamanız adına çağırabilir; bu yüzden paketi ön yüz (front-end) koduna dahil etmeyin. Aşağıdaki [Güvenlik](#security) bölümüne bakın

## 1.5.1 sürümündeki yenilikler

4 MB'tan büyük bir yanıt `PwfSecurityError` ile reddedilir (dosyası yanıtın içinde gelen `getResource()` için sınır 24 MB): tek bir bayt okunmadan Content-Length değerinden ya da akış sınırı geçtiği anda. İmza gövdenin tamamını kapsadığı için ancak gövde geldikten sonra doğrulanabilir; bu yüzden yolda sahte bir yanıt önce belleği doldurabilirdi. Heartbeat artık yalnızca başarılı bir yanıtı cevap sayar: istemcinin tanımadığı şifreli bir hata cevapsız bir heartbeat sayılır ve art arda `maxHeartbeatFailures` kez olursa oturum `NETWORK_LOST` ile kapanır. API aynı kalır

## 1.5.0 sürümündeki yenilikler

Her istek imzalı yanıtların ikinci sürümünü (PWF-REPLY-V2) ister ve bir yanıt ancak sunucunun imzası o isteğin taşıdığı sorgu dizesini, `Authorization` başlığını ve uygulama gizli anahtarını da kapsıyorsa kabul edilir. `Authorization` başlığına başka bir lisans anahtarı koyan, `accountLogin()` çağrısını o uygulamanın gizli anahtarıyla başka bir uygulamaya gönderen veya sorgu dizesi ekleyen bir proxy, istemcinin `PwfSecurityError` ile reddettiği bir yanıt alır; eski yöntemle (PWF-REPLY-V1) imzalanmış bir yanıt da reddedilir. API aynı kaldı ve pwfauth.com her iki sürümü de imzalar, bu yüzden eski sürümler çalışmaya devam eder

## 1.4.0 sürümündeki yenilikler

1.4.0, Node istemcisini Python ve .NET istemcileriyle aynı seviyeye getirir

pwfauth.com hiç yanıt vermediğinde (örneğin adı engelleyen ağlarda: BAE'deki Etisalat "böyle bir alan adı yok" der), aynı istek `https://pwfauth.net` üzerinden aynı sunucuya gider ve istemci bundan sonra onu kullanır. Yalnızca hiçbir sunucuya ulaşmadığı kesin olan veya istemci henüz hiç yanıt almadan zaman aşımına uğrayan istekler oraya gider; bir yanıt, hata yanıtı bile olsa, asla iki kez gönderilmez. `baseUrl` hâlâ yalnızca `https://pwfauth.com` kabul eder. Herhangi bir yanıt gelmeden bağlantısı kopan bir istek (Windows hatası 10054) 0,3 saniye sonra bir kez daha gönderilir

```js
client.supportId;                                   // "48271935": customers give your support this number, not their key

await client.setVariable('theme', 'dark');          // kept on the server for this customer, editable in the panel
const theme = await client.getVariable('theme');    // null when it was never set
const all   = await client.getVariables();          // { theme: 'dark' }
await client.deleteVariable('theme');

if (client.hasAddon('night_city')) loadNightCity(); // client.addons: code, name, lifetime, expiresAt, daysRemaining
const added = await client.redeemAddon(addonKey);   // an add-on key, on the signed-in session
client.on('addonsChanged', (addons) => refreshMenu(addons));

const core = await client.getResource('core.bin');  // a protected file (a Buffer), SHA-256 checked
```

Bu çağrılar reddedildiğinde `PwfRefusedError` ile reddedilir: `errorCode` (`ADDON_KEY_USED`, `NOT_FOUND`, `TOO_MANY_VARS` ...), müşteriye gösterilebilecek sunucu mesajı ve yanıtın tamamı (`response`)

## 1.1.0 sürümündeki yenilikler

* **Uzaktan durdurma atlatılamaz.** Yalnızca şifreli bir yanıt sunucunun cevabı sayılır. Düz bir ret artık oturumu sonsuza kadar açık tutmaz: en sık görülen örnek, sunucunun 5 dakikadan fazla oynanmış bir saati reddetmesidir. Sahte bir `{"success": true}` yanıtı da oturumu açık tutmaz
* **Sahte sunucu reddedilir.** Giriş, düzenli kontrol (heartbeat) veya uygulama içeriği uç noktalarından gelen şifresiz bir "success", kullanıcının oturumunu açmak yerine `PwfSecurityError` ile reddedilir
* **Yanlış bilgisayar saati kendini düzeltir.** İstemci, sunucunun saatine göre farkı uygular ve bir kez yeniden dener. Kapatmak için `autoCorrectClock: false` kullanın
* **Lisansı yeni bir bilgisayara taşıma:** `resetHardwareId(key, reason)`
* **Lisans anahtarlarıyla çalışan hesaplar:** `registerAccountWithKey()` ve `redeemKey()`
* Bağlantı olmadığında daha anlaşılır hatalar ve bir `User-Agent` başlığı

Ayrıntılar için [CHANGELOG.md](CHANGELOG.md) dosyasına bakın

## Hızlı başlangıç

```js
import { PwfClient } from 'pwfauth';

const client = new PwfClient(process.env.PWFAUTH_SECRET);

// The moment an admin bans, pauses, expires, resets or revokes the key — or the
// server becomes unreachable — this fires. Sign the user out here.
client.on('sessionEnded', ({ errorCode, message }) => {
    console.error(`Session ended (${errorCode}): ${message}`);
    process.exit(1);
});

const login = await client.login('XXXXX-XXXXX-XXXXX-XXXXX');
if (!login.success) {
    console.error(login.message);        // safe to show the user
    process.exit(1);
}

client.startHeartbeat();                 // keeps the session alive AND enforces the kill switch
```

## Heartbeat neden önemli

`startHeartbeat()` isteğe bağlı bir kayıt tutma işi değildir; lisans kurallarının uygulandığı noktanın ta kendisidir

* Sunucu, heartbeat göndermeyi bırakan oturumu düşürür. Hiç heartbeat göndermeyen bir istemci bir şey kaybetmez ama iptal edildiğini de asla öğrenmez
* Her heartbeat lisansı yeniden kontrol eder: yasaklama, duraklatma, süre dolması, HWID sıfırlama, silme ve bakım modu, oturumu hemen bir sonraki heartbeat'te sonlandırır
* Yalnızca şifreli ve başarılı bir yanıt cevap sayılır. Art arda `maxHeartbeatFailures` heartbeat (varsayılan 3) böyle bir cevap alamazsa istemci oturumu kendisi sonlandırır:
  * nedenler: yanıt gelmemesi, düz bir ret, sahte bir düz "success" veya istemcinin tanımadığı şifreli bir hata (1.5.1 sürümünden beri);
  * kod `NETWORK_LOST` olur, sunucu saati reddetmeyi sürdürdüyse `CLOCK_SKEW` olur;
  * HTTP 429 için ayrı bir sınır vardır: `maxRateLimitedBeats` (10)

  Bu olmasaydı, lisans alan adını bir güvenlik duvarında engellemek ya da sistem saatini değiştirmek uygulamanın sonsuza kadar çalışmasını sağlardı

Zamanlayıcı için `unref()` çağrılmıştır; bu yüzden tek başına bir süreci açık tutmaz

## Giriş yanıtında neler var

`login.license`, lisans bloğunu sizin için ayrıştırır; entegrasyonların çoğunu tökezleten durum da buna dahildir:

```js
const lic = login.license;

if (lic.isLifetime) {
    console.log(`${lic.licenseKey} — lifetime licence`);
} else {
    console.log(`Expires ${lic.expiresAt.toISOString()} — ${lic.daysRemaining} day(s) left`);
}

// Per-key feature flags you set in the dashboard
if (login.features.pro_tier) enableProExport();
```

| Özellik | Tür | Notlar |
| --- | --- | --- |
| `licenseKey` | string | Etkinleştirilen anahtar |
| `keyType` / `duration` | string / number | `days`, `hours`, `lifetime`, … |
| `hwid` | string | Bu oturumun bağlı olduğu makine |
| `activatedAt` | `Date \| null` | İlk etkinleştirme |
| `expiresAt` | `Date \| null` | **Ömür boyu anahtarlarda `null`** |
| `daysRemaining` | `number \| null` | **Ömür boyu anahtarlarda `null`** |
| `status` | string | `active` |
| `isLifetime` | boolean | `expiresAt === null` için kısayol |

API'nin ileride eklediği her alana, paket güncellemesi beklemeden `login.data` (ayrıştırılmış ham JSON) üzerinden erişmeye devam edebilirsiniz

## Başka neler yapar

```js
const status = await client.checkKey(key);          // no session, no seat consumed
const info   = await client.getAppInfo();           // name, version, download URL, socials
const texts  = await client.getTexts();             // remote strings, per-key overrides
const slides = await client.getSlides();            // announcement slides
const update = await client.checkUpdate('1.4.2');   // OTA: version, sha256, download URL
const trial  = await client.createTrial();          // free trial for this machine

// User accounts (the username/password half of the platform)
await client.registerAccount('alice', 's3cret', 'alice@example.com');
await client.registerAccountWithKey('alice', 's3cret', key);   // when the app wants a key at sign-up
await client.accountLogin('alice', 's3cret');                  // opens a session, like login()
await client.redeemKey(anotherKey);                            // adds the key's time to the account
await client.changeAccountPassword('alice', 's3cret', 'n3w!'); // signs the account out everywhere

await client.logout();                               // ends the session (the key stays bound here)
```

## Lisansı yeni bir bilgisayara taşıma

```js
let login = await client.login(key);
if (login.errorCode === PwfErrorCodes.HWID_MISMATCH || login.errorCode === PwfErrorCodes.DEVICE_LIMIT) {
    if (await askUser('This key is used on another computer. Move it here?')) {
        const moved = await client.resetHardwareId(key, 'New laptop');
        if (moved.success) login = await client.login(key);
        else console.error(moved.message);          // e.g. the cooldown: "try again in 11 hours"
    }
}
```

Taşıma işlemi anahtarın tüm makinelerle bağını kaldırır ve oturumlarını sonlandırır. Müşterilerin anahtarlarını kendilerinin taşıyıp taşıyamayacağına ve iki taşıma arasındaki bekleme süresine (varsayılan 12 saat) App Settings bölümünde siz karar verirsiniz

Bu istemcinin henüz sarmalamadığı uç noktalara yine de erişilebilir: `postEnvelope`, `getEnvelope` ve `postPlain` herkese açıktır, `CryptoEnvelope` da öyle

## Hataları ele alma

API'nin yalnızca "hayır" diyen bir cevabı, `success === false` ile çözülen (resolved) bir promise'tir. Yalnızca aktarım ve şifreleme sorunlarında promise reddedilir (reject):

```js
import { PwfHttpError, PwfCryptoError, PwfSecurityError, PwfHardwareIdError, PwfErrorCodes } from 'pwfauth';

try {
    const res = await client.login(key);
    if (!res.success) {
        if (res.errorCode === PwfErrorCodes.HWID_MISMATCH) showMoveLicenseDialog();
        else console.error(res.message);
    }
} catch (e) {
    if (e instanceof PwfSecurityError) console.error('Not the license server — never unlock on this.');
    if (e instanceof PwfHttpError)     console.error(`No usable reply (${e.status}): ${e.message}`);   // 401 = wrong app secret, 0 = no connection
    if (e instanceof PwfCryptoError)   console.error('Wrong app secret for this application.');
    if (e instanceof PwfHardwareIdError) console.error('Windows gave no machine id, so the key cannot be bound to this PC');
}
```

Her istek bir `AbortSignal` kabul eder:

```js
await client.login(key, { signal: AbortSignal.timeout(5000) });
```

## Yapılandırma

```js
const client = new PwfClient({
    appSecret: process.env.PWFAUTH_SECRET,
    baseUrl: 'https://pwfauth.com',
    hardwareId: myOwnFingerprint,   // default: getHardwareId()
    timeoutMs: 15000,
    maxHeartbeatFailures: 3,        // beats without an encrypted success before NETWORK_LOST
    maxRateLimitedBeats: 10,        // separate budget for HTTP 429
    autoCorrectClock: true,         // repair a wrong system clock from the server's time
    maxClockDriftSeconds: 300,      // must match the server
    userAgent: 'MyApp/2.0',         // default: pwfauth-node/<version>
    fetch: myFetch,                 // inject for proxies or tests
});
```

## Donanım kimliği

`getHardwareId()`, Windows'ta şifreleme altyapısının MachineGuid değerini kayıt defterinin 64 bit görünümünden okur; böylece 32 bit ve 64 bit Node aynı kimliği alır. Sistem klasöründeki `reg.exe` dosyasını tam yoluyla çalıştırır, PATH'te veya çalışma klasöründe bulunan aynı adlı bir dosyayı asla kullanmaz; bir ilke `reg.exe`yi engellediğinde kayıt defterini PowerShell üzerinden okur. Windows 11 24H2'de kaldırılan `wmic` aracını kullanmaz. Linux `/etc/machine-id` değerini, macOS platform UUID'sini gönderir; makine kimliği olmayan bir Linux sistemi (bazı konteynerlerde olduğu gibi) ana bilgisayar adını gönderir. Windows MachineGuid vermediğinde `login()`, `accountLogin()` ve `createTrial()`, başka bilgisayarların da paylaşabileceği uydurma bir kimlik göndermek yerine `PwfHardwareIdError` ile reddedilir. Aynı makine bu istemcide, [.NET istemcisinde](https://www.nuget.org/packages/PWFAuth) ve [Python istemcisinde](https://pypi.org/project/pwfauth/) aynı HWID'yi üretir; böylece kullanıcı cihaz sınırına takılmadan bunlar arasında geçiş yapabilir

1.2.0'a kadar, 64 bit Windows üzerindeki 32 bit Node veya bir ilkenin `reg.exe`yi engellediği bilgisayarlar ana bilgisayar adını gönderiyordu. 1.3.0'dan itibaren istemci oturum açarken bu eski kimliği `hwid_prev` olarak birlikte gönderir; sunucu da hâlâ ona bağlı olan anahtarı, hesabı veya kullanılmış denemeyi bir kez yeni kimliğe taşır. Güncellemeyi yayımladığınızda müşterileriniz cihaz haklarını korur

<a id="security"></a>
## Güvenlik

Zarf protokolü şifrelemeyi uygulama gizli anahtarıyla yapar; bu nedenle istemciyi çalıştıran her ortamın bu anahtara sahip olması gerekir. Bu şu anlama gelir:

* **Sunucu tarafında tutun.** Asla bir tarayıcıya, mobil uygulama paketine veya kontrol etmediğiniz herhangi bir istemciye göndermeyin
* Ortam değişkeninden (`process.env.PWFAUTH_SECRET`) veya bir gizli anahtar yöneticisinden okuyun; asla commit etmeyin
* Sızarsa paneldeki anahtarı yenileyin (rotate). Yenileme, dağıtılmış tüm kopyaları geçersiz kılar; bu yüzden geçişi önceden planlayın

## Lisans

MIT © PWF Auth

Özel fetch örnekleri güvenilir uygulama kodu sayılır: bunları yönlendirmeleri reddedecek ve TLS sertifikalarını doğrulayacak şekilde yapılandırın. SDK, enjekte edilen bir aktarım katmanının iç işleyicisini inceleyemez. Bağımsız yanıt imzası doğrulaması yine de uygulanır
