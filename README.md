# <img src="src/DPIbox.App/Assets/dpibox.png" alt="" width="28" /> DPIbox

DPIbox, DPI engelini yalnızca seçtiğiniz uygulamalar ve siteler için aşan bir Windows aracıdır. VPN değildir, seçmediğiniz trafiğe dokunmaz.

**[İndir (Windows x64)](https://github.com/berketerz/DPIbox/releases/latest/download/DPIbox-win-x64.zip)** · [Tüm sürümler](https://github.com/berketerz/DPIbox/releases)

## Kurulum

1. Zip dosyasını bir klasöre çıkarın. .NET kurmanız gerekmez.
2. `DPIbox.exe` dosyasını yönetici olarak çalıştırın.
3. **Başlat**'a basın.

## Özellikler

- Roblox (görsel CDN'leri dahil) ve Discord için hazır profiller vardır. Başka `.exe` dosyaları ve alan adları da ekleyebilirsiniz.
- Otomatik ayar, bulunduğunuz ağda çalışan DNS, mod ve TTL değerlerini birkaç saniyede bulur ve o ağ için hatırlar.
- İsterseniz Windows ile birlikte sistem tepsisinde açılır.
- Arayüz Türkçe ve İngilizcedir.

## Mobil veri kullanımı

Trafik uzak bir sunucudan geçmez. DPIbox yalnızca bağlantının başındaki TLS ClientHello paketini böler; bunun ek yükü yaklaşık 40–160 bayttır. DNS yanıtları (DoH) 120 saniye önbellekte tutulur.

## Sorun giderme

**Uygulama açılmıyor:** Windows 11'deki Akıllı Uygulama Denetimi imzasız `.exe` dosyalarını engelleyebilir.

**Antivirüs uyarı veriyor:** `WinDivert64.sys` karantinaya alınırsa DPIbox klasörünü istisnalara ekleyin. Bunu yalnızca dosyaları bu deponun sürümler sayfasından indirdiyseniz yapın.

## Kaldırma

Ayarlar'daki kaldırma seçeneği, WinDivert servisi dahil uygulamayı temizler.

## Kaynaktan derleme

Windows 10/11 (x64) ve [.NET 10 SDK](https://dotnet.microsoft.com/) gerekir.

```powershell
dotnet build DPIbox.sln -c Release
dotnet tests/DPIbox.Tests/bin/Release/net10.0-windows/DPIbox.Tests.dll
```

## Teşekkür

Paket yakalama için [WinDivert](https://github.com/basil00/WinDivert) (LGPLv3 / GPLv2) kullanılır.
