<div align="center">

<img src="src/DPIbox.App/Assets/dpibox.png" alt="DPIbox Logo" width="120" />

<h1>DPIbox</h1>

<p><strong>Windows için hedef odaklı, mobil veri dostu ve akıllı DPI aşma aracı.</strong><br/>
Tüm bilgisayarı değil, <strong>sadece seçtiğiniz uygulamaları ve web sitelerini</strong> korur.</p>

<p>
  <a href="https://github.com/berketerz/DPIbox/releases/latest">
    <img src="https://img.shields.io/github/v/release/berketerz/DPIbox?style=for-the-badge&color=00B894&labelColor=111115" alt="Latest Release" />
  </a>
  <a href="https://github.com/berketerz/DPIbox/releases">
    <img src="https://img.shields.io/github/downloads/berketerz/DPIbox/total?style=for-the-badge&color=14B8A6&labelColor=111115" alt="Downloads" />
  </a>
  <img src="https://img.shields.io/badge/Windows-10%20%2F%2011%20x64-0D3B4C?style=for-the-badge&logo=windows&logoColor=white&labelColor=111115" alt="Windows 10/11 x64" />
  <img src="https://img.shields.io/badge/.NET-10.0-512BD4?style=for-the-badge&logo=dotnet&logoColor=white&labelColor=111115" alt=".NET 10" />
  <img src="https://img.shields.io/badge/Dil-TR%20%7C%20EN-1E293B?style=for-the-badge&labelColor=111115" alt="TR | EN" />
</p>

<br/>

<p>
  <a href="https://github.com/berketerz/DPIbox/releases/latest/download/DPIbox-win-x64.zip">
    <img src="https://img.shields.io/badge/%E2%AC%87%20HAZIR%20UYGULAMAYI%20%C4%B0ND%C4%B0R%20(Win%20x64)-00B894?style=for-the-badge&labelColor=0D3B4C" alt="Hazır Uygulamayı İndir" height="40" />
  </a>
  &nbsp;
  <a href="https://github.com/berketerz/DPIbox/archive/refs/heads/main.zip">
    <img src="https://img.shields.io/badge/%F0%9F%93%A6%20KAYNAK%20KODLARIYLA%20%C4%B0ND%C4%B0R-1E293B?style=for-the-badge&labelColor=111115" alt="Kaynak Kodlarıyla İndir" height="40" />
  </a>
</p>

</div>

---

## ✨ Neden DPIbox?

<table>
<tr>
<td width="50%">

### 🎯 Sadece Seçili Hedefler
Tüm sistem trafiğine dokunmak yerine **yalnızca seçtiğiniz `.exe` uygulamalarına ve domain'lere** müdahale eder. YouTube, Google, oyun içi UDP paketleri ve diğer tüm uygulamalar **%0 gecikme** ile doğrudan geçer.

</td>
<td width="50%">

### ⚡ Akıllı Ayar (Auto-Tune)
Her bilgisayarda ve her operatörde tek tek TTL/mod denemeye son! **Akıllı Ayar** bağlı olduğunuz ağı test ederek çalışan en hızlı DNS, Mod ve TTL değerini birkaç saniyede bulur ve **o ağ için kaydeder** (Wi-Fi ↔ Mobil Veri değişimlerini otomatik algılar).

</td>
</tr>
<tr>
<td width="50%">

### 📱 Mobil Veri Dostu (~%0 Ekstra Veri)
VPN değildir — trafiğinizi başka sunucudan geçirmez. Yalnızca bağlantı açılışındaki ilk `TLS ClientHello` paketini işler (~40–160 bayt). Yerleşik **120 saniyelik DNS önbelleği** sayesinde tekrarlı sorgular 0 bayt harcar.

</td>
<td width="50%">

### 🎮 Roblox & Discord Hazır
**Roblox** (tüm görsel/thumbnail `rbxcdn.com` sunucuları dahil) ve **Discord** (uygulama + ses + medya) tek tıkla açılabilen hazır profillerle gelir. Ayrıca istediğiniz her `.exe` veya web sitesini ekleyebilirsiniz.

</td>
</tr>
<tr>
<td width="50%">

### 🫧 Modern Liquid Glass Arayüz
Windows 11 uyumlu, sürüklenebilir, **Türkçe / English** canlı dil destekli, düşük kaynak tüketimli modern karanlık arayüz. Windows açılışında pencere göstermeden sistem tepsisinde sessizce başlayabilir.

</td>
<td width="50%">

### 🧹 Tek Tıkla Temiz Kaldırma
Ayarlar altındaki **DPIbox'ı Kaldır** seçeneği ile `WinDivert` çekirdek servisini, Windows otomatik başlatma görevini, önbelleği ve uygulama dosyalarını kalıntı bırakmadan temizler.

</td>
</tr>
</table>

---

## 📊 Karşılaştırma

| Özellik | **DPIbox** | Klasik DPI Araçları | VPN |
| :--- | :---: | :---: | :---: |
| Sadece seçili uygulama (`.exe`) & site | ✅ | ❌ *(Tüm sistem)* | ⚠️ *(Çoğu ücretli)* |
| Ağa göre **Akıllı Ayar** + hafıza | ✅ | ❌ *(Manuel `.cmd`)* | — |
| Ekstra mobil veri tüketimi | **~%0** *(~160 B / bağlantı)* | Düşük | ❌ *(Yüksek tünel yükü)* |
| Oyun içi ping artışı | **Yok (0 ms)** | Yok | ❌ *(Artar)* |
| Roblox görsel/CDN uyumluluğu | ✅ *(DoH + IP önbelleği)* | ⚠️ *(Sık sık bozulur)* | ✅ |
| Türkçe / İngilizce modern arayüz | ✅ | ❌ *(Konsol)* | ✅ |

---

## 🚀 Kurulum & Kullanım (30 Saniye)

1. **[DPIbox-win-x64.zip](https://github.com/berketerz/DPIbox/releases/latest/download/DPIbox-win-x64.zip)** dosyasını indirin *(ekstra .NET kurulumu gerektirmez)*.
2. ZIP dosyasına sağ tıklayıp **Tümünü Ayıkla (Extract All)** ile bir klasöre çıkarın *(içinde `DPIbox.exe`, `WinDivert.dll` ve `WinDivert64.sys` yan yana olmalıdır)*.
3. **`DPIbox.exe`** dosyasını çalıştırıp Yönetici (Administrator) izni verin.
4. **Başlat**'a basın — yeni bir ağdaysanız **Akıllı Ayar** birkaç saniyede sizin operatörünüze en uygun DNS + Mod + TTL ayarını bulup kaydedecektir!

> **Not:** Windows 11'de *Smart App Control (Akıllı Uygulama Denetimi)* açıksa imzasız `.exe` dosyalarını engelleyebilir. Antivirüsünüz `WinDivert64.sys` sürücüsünü karantinaya alırsa DPIbox klasörünü istisnalara eklemeniz yeterlidir.

---

## 🧠 Nasıl Çalışır?

```mermaid
flowchart LR
    A["Uygulama / Tarayıcı"] --> B["WinDivert 2.2 (Sadece Giden 443 / 80 / 53)"]
    B --> C{"Seçili Uygulama veya Site mi?"}
    C -- "Hayır" --> D["Dokunmadan Geçir (0 Bayt / 0 ms)"]
    C -- "Evet" --> E["Seçili Cloudflare DoH 1.1.1.1 + 120s Önbellek"]
    E --> F["2-Bayt TLS Bölme + Seçili QUIC Engelleme"]
    F --> G["Discord / Roblox / Özel Hedefler"]
```

---

<details>
<summary><strong>🛠️ Geliştiriciler İçin: Kaynak Koddan Derleme & Proje Yapısı</strong></summary>

### Gereksinimler
* Windows 10 / 11 (x64)
* [.NET 10 SDK](https://dotnet.microsoft.com/)

### Derleme & Birim Testleri
```powershell
dotnet build DPIbox.sln -c Release
dotnet tests/DPIbox.Tests/bin/Release/net10.0-windows/DPIbox.Tests.dll
```

### Mimari
* `src/DPIbox.Core` — UI'dan tamamen bağımsız çekirdek ağ motoru (`WinDivert` P/Invoke, işlem/port takibi, TLS SNI / HTTP / DNS ayrıştırıcı, paket bölme, seçili DoH ve `AutoTuner`).
* `src/DPIbox.App` — WebView2 tabanlı Apple Liquid Glass arayüz, sistem tepsisi, başlangıç yöneticisi ve temiz kaldırıcı.
* `tests/DPIbox.Tests` — 28 adet birim testi (WinDivert ABI, SNI bölme, DNS A-kaydı, hedef eşleştirme, AutoTuner).
* `native/x64` — Resmi [WinDivert 2.2.2](https://github.com/basil00/WinDivert) kütüphane ve sürücü dosyaları.

</details>

---

<div align="center">
  <sub>Paket yakalama altyapısı için <a href="https://github.com/basil00/WinDivert">WinDivert</a> (LGPLv3 / GPLv2) kullanılmıştır.</sub>
</div>
