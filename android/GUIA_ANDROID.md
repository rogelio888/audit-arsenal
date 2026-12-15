# Guía de Auditoría Profunda — Teléfonos Android (ADB + MVT + MobSF)

## 1. Conexión por USB o Wi-Fi (Sin Root)

### Opción A: Por Wi-Fi (Depuración inalámbrica — Recomendada para Xiaomi/Redmi)
Si Windows carga el driver genérico `WinUsb Device` por USB y `adb devices` sale vacío, usa Wi-Fi:
1. En el teléfono: **Ajustes → Acerca del teléfono → toca 7 veces "Número de compilación"**.
2. Ve a **Opciones de desarrollador → activa "Depuración inalámbrica"** y entra a esa opción.
3. Toca **"Vincular dispositivo con código de vinculación"**:
   ```powershell
   adb pair IP:PUERTO_VINCULACION CODIGO_6_DIGITOS
   ```
4. Luego ejecuta la auditoría apuntando al **IP:PUERTO principal** que aparece arriba en *Depuración inalámbrica*:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\android\audit-android.ps1 -Target "192.168.1.X:4XXXX"
   ```
*(Tip: mantén la pantalla del teléfono desbloqueada durante los 10 segundos que tarda la auditoría para evitar que entre en reposo y marque `device offline`).*

---

## 2. Cómo detectar malware / spyware manualmente en el reporte
1. **Accesibilidad (`enabled_accessibility_services`):** si aparece cualquier app desconocida aquí, desinstálala de inmediato (puede leer contraseñas y simular clics).
2. **Instalador externo (`Sección 3.1`):** revisa cualquier paquete que **no** diga `installer=com.android.vending` (Play Store).
3. **Permiso `REQUEST_INSTALL_PACKAGES`:** quítale el permiso *"Instalar aplicaciones desconocidas"* a navegadores (`chrome`, `brave`) y mensajería (`whatsapp`, `telegram`).

---

## 3. Extraer un APK sospechoso para analizarlo en MobSF o VirusTotal
Si ves un paquete sospechoso (ej. `com.ejemplo.raro`), **no lo borres antes de extraerlo** si quieres analizar qué hacía:

```powershell
# 1. Ver la ruta del APK dentro del teléfono:
adb shell pm path com.ejemplo.raro

# 2. Copiar el APK a tu carpeta reports/ (solo lectura):
adb pull /data/app/.../base.apk .\reports\sospechoso.apk
```
Luego puedes subir `sospechoso.apk` a **VirusTotal** o analizarlo localmente con **MobSF** (`MobSF/Mobile-Security-Framework-MobSF`).

---

## 4. Auditoría avanzada con MVT (Amnesty Tech `mvt-project/mvt`)
Para buscar indicadores conocidos de spyware/stalkerware (Pegasus, Predator, stalkerware comercial):
```powershell
pip install mvt
mvt-android download-iocs
mvt-android check-adb -o .\reports\mvt-android
```
*(Al terminar cualquier auditoría, recuerda desactivar **Depuración inalámbrica** y **Depuración por USB** en tu teléfono).*
