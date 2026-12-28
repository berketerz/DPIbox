# DPIbox

<p align="center">
  <img src="src/DPIbox.App/Assets/dpibox.png" alt="DPIbox Logo" width="128" />
</p>

**DPIbox**, Windows için geliştirilmiş; tüm sistemi etkilemeden **sadece seçili uygulamalara (`.exe`) ve seçili web adreslerine** DPI bypass uygulayan hafif, mobil veri dostu bir ağ aracıdır.

## İndirme

| Seçenek | Açıklama | İndir |
| :--- | :--- | :--- |
| **Hazır Uygulama (Windows x64)** | Ekstra kurulum (.NET vb.) gerektirmez. ZIP'ten çıkarıp `DPIbox.exe`'ye tıklayarak hemen kullanabilirsiniz. | **[DPIbox-win-x64.zip İndir](https://github.com/berketerz/DPIbox/releases/latest/download/DPIbox-win-x64.zip)** |
| **Kaynak Kodlarıyla Birlikte (Tüm Proje)** | Tüm C# kaynak kodları, testler ve proje dosyaları (`DPIbox.sln`). | **[Kaynak Kodunu İndir (.zip)](https://github.com/berketerz/DPIbox/archive/refs/heads/main.zip)** |
| **Tüm Sürümler** | Eski ve güncel sürümlerin listesi. | **[GitHub Releases](https://github.com/berketerz/DPIbox/releases)** |

> **Not:** WinDivert ağ sürücüsü için uygulama Yönetici (Administrator) izni ister. Windows 11'de *Smart App Control (Akıllı Uygulama Denetimi)* açıksa imzasız `.exe` dosyalarını engelleyebilir.

## Özellikler
* **Akıllı Otomatik Ayar (Auto-Tune):** Yeni bir bilgisayarda veya ağda tek tıkla çalışan DNS, bypass modu ve TTL değerini otomatik test edip bulur; o ağ için kaydeder (Wi-Fi / Mobil Veri değişimlerini otomatik algılar).
* **Uygulama & Domain Bazlı Hedefleme:** Tüm trafiği değiştirmek yerine yalnızca seçtiğiniz `.exe` uygulamalarına veya web adreslerine (alt domain'ler dahil) müdahale eder.
* **Mobil Veri Dostu:** VPN değildir; yalnızca bağlantı açılışındaki ilk `TLS ClientHello` / `HTTP` paketini işler. Oyun içi UDP trafiğine, ses/video akışlarına ve gelen paketlere dokunmaz.
* **Hazır Profiller:** **Roblox** (tüm görsel/CDN adresleri dahil) ve **Discord** (uygulama + medya/ses) için tek tıkla açılabilen hazır profiller.
* **Seçili DNS (Cloudflare DoH `1.1.1.1`):** Yalnızca seçili hedefler için hem IPv4 hem IPv6 DNS sorgularını şifreli Cloudflare DoH üzerinden çözer ve 120 saniye yerel önbellekte tutar. (Alternatif olarak Yandex UDP `1253` ve OpenDNS UDP `5353` desteklenir.)
* **Seçili QUIC (UDP 443) Engelleme:** Sadece hedef uygulama/CDN IP'leri için QUIC'i engelleyerek temizce TCP/TLS 443'e geçmesini sağlar.
* **Arka Planda Otomatik Başlatma:** İsteğe bağlı olarak Windows açılışında pencere göstermeden sistem tepsisinde (tray) aktif başlar.
* **Modüler Mimari:** Çekirdek ağ motoru (`DPIbox.Core`) ile arayüz (`DPIbox.App`) tamamen ayrıdır.

## Gereksinimler & Derleme
* Windows 10 / 11 (x64)
* [.NET 10 SDK](https://dotnet.microsoft.com/)
* Yönetici (Administrator) izni (WinDivert sürücüsü için)

```powershell
dotnet build DPIbox.sln -c Release
```

Derlenmiş uygulama `src/DPIbox.App/bin/Release/net10.0-windows/DPIbox.exe` konumunda oluşur.

### Birim Testlerini Çalıştırma
```powershell
dotnet tests/DPIbox.Tests/bin/Release/net10.0-windows/DPIbox.Tests.dll
```

## Proje Yapısı
* `src/DPIbox.Core` — WinDivert 2.2 P/Invoke, işlem/port takibi, TLS SNI / HTTP / DNS ayrıştırıcı, paket bölme ve seçili DoH motoru.
* `src/DPIbox.App` — Klasik Windows Forms arayüzü, sistem tepsisi ve Windows başlangıç yöneticisi.
* `tests/DPIbox.Tests` — Paket ayrıştırma, SNI bölme, DNS ve hedef eşleştirme birim testleri.
* `native/x64` — Resmi [WinDivert 2.2.2](https://github.com/basil00/WinDivert) kütüphane ve sürücü dosyaları.

## Teşekkür
* Paket yakalama ve yönlendirme altyapısı için [WinDivert](https://github.com/basil00/WinDivert) (LGPLv3 / GPLv2).
