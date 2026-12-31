# <img src="src/DPIbox.App/Assets/dpibox.png" alt="" width="28" /> DPIbox

DPIbox, DPI engelini yalnızca seçtiğiniz uygulamalar ve siteler için aşan bir Windows aracıdır. Seçmediğiniz trafiğe dokunmaz.

**[İndir — DPIbox Setup (Windows x64)](https://github.com/berketerz/DPIbox/releases/latest/download/DPIbox-Setup.exe)** · [Taşınabilir ZIP](https://github.com/berketerz/DPIbox/releases/latest/download/DPIbox-win-x64.zip) · [Tüm sürümler](https://github.com/berketerz/DPIbox/releases)

## Kurulum

1. `DPIbox-Setup.exe` dosyasını indirip kurun. .NET kurmanız gerekmez.
2. DPIbox'ı açıp **Akıllı Ayar**'a basın; bulunduğunuz ağ için en uygun yöntemi birkaç saniyede bulup kaydeder.

## Özellikler

- Roblox (oyun sunucuları ve görsel CDN'leri dahil) ve Discord (uygulama + ses) için hazır profiller vardır. Başka `.exe` dosyaları ve web siteleri de ekleyebilirsiniz.
- **Akıllı Ayar**, bulunduğunuz ağda çalışan DNS, DPI bypass modu ve TTL değerini otomatik bulur; yerel DPI'ın tamamen engellendiği ağlarda (örn. Superonline İstanbul) yalnızca seçili hedefler için yerleşik Wintun L3 WARP yedek tüneline geçer.
- İsterseniz Windows ile birlikte sistem tepsisinde sessizce açılır.
- Arayüz Türkçe ve İngilizcedir.

## Mobil veri kullanımı

Yerel DPI modlarında trafik uzak bir sunucudan geçmez; yalnızca bağlantının başındaki TLS ClientHello paketi bölünür (~40–160 bayt ek yük). Yedek tünel modunda bile yalnızca seçtiğiniz uygulama ve siteler tünelden geçer; diğer tüm internet trafiğiniz doğrudan gider.

## Sorun giderme

**Uygulama açılmıyor:** Windows 11'deki Akıllı Uygulama Denetimi imzasız `.exe` dosyalarını engelleyebilir.

**Antivirüs uyarı veriyor:** `WinDivert64.sys` karantinaya alınırsa DPIbox klasörünü istisnalara ekleyin. Bunu yalnızca dosyaları bu deponun sürümler sayfasından indirdiyseniz yapın.

## Kaldırma

Windows **Uygulamalar ve Özellikler** ekranından veya DPIbox Ayarlar menüsündeki kaldırma seçeneğinden WinDivert servisi dahil tamamen kaldırabilirsiniz.

## Kaynaktan derleme

Windows 10/11 (x64) ve [.NET 10 SDK](https://dotnet.microsoft.com/) gerekir.

```powershell
dotnet build DPIbox.sln -c Release
dotnet tests/DPIbox.Tests/bin/Release/net10.0-windows/DPIbox.Tests.dll
```

## Teşekkür

Paket yakalama için [WinDivert](https://github.com/basil00/WinDivert), sanal ağ adaptörü için [Wintun](https://www.wintun.net/) ve yedek MASQUE tüneli için [usque](https://github.com/Diniboy1123/usque) kullanılır.
