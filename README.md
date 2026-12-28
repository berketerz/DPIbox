<div align="center">

<img src="src/DPIbox.App/Assets/dpibox.png" alt="DPIbox" width="84" />

# DPIbox

Sadece seçili uygulama ve web sitelerine uygulanan, mobil veri dostu Windows DPI aracı.

[Hazır Uygulamayı İndir (Win x64)](https://github.com/berketerz/DPIbox/releases/latest/download/DPIbox-win-x64.zip) · [Kaynak Kodunu İndir (.zip)](https://github.com/berketerz/DPIbox/archive/refs/heads/main.zip) · [Sürümler](https://github.com/berketerz/DPIbox/releases)

</div>

---

## Ne Yapar?

- **Hedef Odaklı:** Tüm bilgisayarı değil, yalnızca seçtiğiniz `.exe` uygulamalarını ve domain'leri işler. Diğer trafiğe dokunmaz.
- **Akıllı Ayar:** Bağlı olduğunuz ağda çalışan en uygun DNS, Mod ve TTL ayarını birkaç saniyede bulur ve o ağ için hatırlar.
- **Mobil Veri Dostu:** VPN değildir; yalnızca bağlantı başındaki ilk `TLS ClientHello` paketini böler (~40–160 bayt). 120 saniyelik yerel DoH önbelleği kullanır.
- **Hazır Profiller:** Roblox (görsel CDN'leri dahil) ve Discord tek tıkla açılır; istediğiniz başka uygulama veya siteyi ekleyebilirsiniz.
- **Arka Plan & Temiz Kaldırma:** Windows açılışında tepside sessizce başlayabilir; Ayarlar'dan WinDivert servisi dahil tek tıkla kaldırılabilir. İngilizce ve Türkçe destekler.

## Kurulum

1. [DPIbox-win-x64.zip](https://github.com/berketerz/DPIbox/releases/latest/download/DPIbox-win-x64.zip) dosyasını indirip klasöre çıkarın *(ekstra .NET kurulumu gerekmez)*.
2. `DPIbox.exe` dosyasını Yönetici olarak çalıştırıp **Başlat**'a basın.

> Windows 11'de *Smart App Control* açıksa imzasız `.exe` dosyalarını engelleyebilir. Antivirüsünüz `WinDivert64.sys` dosyasını karantinaya alırsa klasörü istisnalara ekleyin.

## Kaynak Koddan Derleme

Gereksinimler: Windows 10/11 (x64) ve [.NET 10 SDK](https://dotnet.microsoft.com/).

```powershell
dotnet build DPIbox.sln -c Release
dotnet tests/DPIbox.Tests/bin/Release/net10.0-windows/DPIbox.Tests.dll
```

---

Paket yakalama için [WinDivert](https://github.com/basil00/WinDivert) (LGPLv3 / GPLv2) kullanılmıştır.
