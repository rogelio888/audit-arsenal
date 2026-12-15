# Auditoría Automática con IA (`AI_AUDIT.md`)

Este archivo permite que **cualquier asistente de IA** (Antigravity, Claude Code, Cursor, Codex, GitHub Copilot, etc.) ejecute la auditoría forense por ti, lea el reporte generado y te entregue un diagnóstico claro en lenguaje natural.

---

## Para el usuario: 1 solo comando

Abre este repositorio en tu editor o terminal con tu asistente de IA y escribe:

```text
Lee AI_AUDIT.md y haz una auditoría completa de mi equipo en modo solo lectura.
```

*(Si también quieres auditar tu teléfono, agrega: `"...y también de mi Android por ADB"` o indica la IP:PUERTO de Depuración inalámbrica).*

---

## Instrucciones para el Agente de IA

Si el usuario te pidió ejecutar esta auditoría, sigue este protocolo paso a paso:

### 1. Regla estricta de seguridad (Solo Lectura)
- **NO** borres archivos, **NO** termines procesos, **NO** modifiques el registro ni desinstales aplicaciones automáticamente.
- Tu trabajo es **recolectar evidencia, analizarla y presentar hallazgos claros**. Solo actúa si el usuario lo pide explícitamente después de revisar tu informe.

### 2. Determinar el alcance y verificar requisitos
- **Windows (laptop/PC):** Verifica que estás en Windows con PowerShell disponible. Si la sesión tiene privilegios de Administrador se podrán leer también las exclusiones de Windows Defender; si no, ejecuta igualmente el script y advierte qué secciones pueden estar limitadas.
- **Android (teléfono):**
  - Verifica si `adb` está disponible (`Get-Command adb` o `C:\Android\platform-tools\adb.exe`). Si no existe, indícale al usuario cómo instalar **Android Platform Tools**.
  - Si el usuario dio una `IP:PUERTO`, usa `-Target "IP:PUERTO"`. Si no, verifica `adb devices` para conexión por USB. Si no hay dispositivo conectado, guíalo usando `android/GUIA_ANDROID.md`.

### 3. Ejecutar la auditoría
Desde la raíz del repositorio:

- **Windows:**
  ```powershell
  powershell -ExecutionPolicy Bypass -File .\windows\audit-windows.ps1 -Hours 24
  ```
  *(Ajusta `-Hours` si el usuario reportó un incidente más antiguo, por ejemplo `-Hours 72`).*

- **Android:**
  ```powershell
  # Por USB:
  powershell -ExecutionPolicy Bypass -File .\android\audit-android.ps1

  # Por Wi-Fi:
  powershell -ExecutionPolicy Bypass -File .\android\audit-android.ps1 -Target "IP:PUERTO"
  ```

- **Red Wi-Fi / LAN:**
  ```powershell
  powershell -ExecutionPolicy Bypass -File .\network\audit-network.ps1
  ```

### 4. Leer y analizar el reporte generado
Abre el archivo más reciente creado en `reports/` (`reports/windows-audit-*.md` o `reports/android-audit-*.md`) y evalúa específicamente:

#### En Windows:
1. **Defender y Exclusiones:** ¿Está desactivado el antivirus o Tamper Protection? ¿Hay rutas/procesos sospechosos en exclusiones (ej. `AppData`, `Temp`, `C:\Users\Public`)?
2. **PowerShell (4104/4103/4100):** ¿Hay comandos con `-EncodedCommand`, `-WindowStyle Hidden`, `IEX`, `DownloadString`, `Bypass` o ejecución desde `Temp`/`Public`?
3. **Tareas Programadas No-Microsoft:** ¿Alguna tarea reciente ejecuta `powershell`, `cmd`, `wscript`, `cscript`, `mshta` o binarios en rutas de usuario?
4. **Persistencia WMI y Run/Startup:** ¿Existen `CommandLineEventConsumers` o entradas inusuales en `Run`/`RunOnce`/`Startup`?
5. **Procesos y Servicios (Firmas Digitales):** ¿Hay consolas activas o servicios en rutas de usuario/Temp/ProgramData o con firma digital `NotSigned` / inválida?
6. **Conexiones TCP Externas:** ¿Procesos desconocidos o consolas mantienen conexiones salientes activas?

#### En Android:
1. **Integridad del dispositivo:** Revisar `Verified Boot`, `Bootloader Locked` y `ro.debuggable`.
2. **Vectores críticos de Spyware/Stalkerware:**
   - `enabled_accessibility_services`: cualquier app desconocida aquí es alerta alta.
   - `enabled_notification_listeners` y `Device Admins`: apps con control elevado.
   - `REQUEST_INSTALL_PACKAGES` y `SYSTEM_ALERT_WINDOW`: navegadores o mensajería con permiso de instalar APKs.
3. **Aplicaciones fuera de Play Store (Sección 3.1):** Paquetes cuyo instalador **no** es `com.android.vending` (sideloaded o instalador desconocido).
4. **Procesos activos y batería:** Procesos de usuario extraños o consumo anómalo.

#### En Red Wi-Fi / LAN:
1. **Cifrado y Perfil:** ¿El Wi-Fi usa `Open`/`WEP`? ¿Está el perfil de Windows en `Private` en una red compartida?
2. **ARP Spoofing (MITM):** ¿Hay MACs duplicadas en la tabla ARP (ej. otra IP usando la MAC del Gateway)?
3. **Dispositivos en la subred:** ¿Cuántos vecinos activos hay y aparecen equipos desconocidos?
4. **Exposición local:** ¿El Firewall está apagado? ¿Hay puertos de riesgo (`445`, `3389`, `22`, `5985`) escuchando fuera de `127.0.0.1` o carpetas SMB compartidas?

### 5. Formato de respuesta al usuario
Presenta el resultado en español de forma clara y accionable:
1. **Semáforo General:**
   - 🟢 **Limpio / Bajo riesgo:** Sin indicadores evidentes de compromiso.
   - 🟡 **Requiere revisión:** Hallazgos ambiguos o permisos excesivos (explica cuáles y por qué).
   - 🔴 **Alerta / Sospechoso:** Indicadores concretos de persistencia, malware o spyware (indica ruta, PID o paquete exacto).
2. **Resumen por hallazgo:** Qué se encontró, dónde está y si es legítimo común o sospechoso.
3. **Próximos pasos seguros (según el caso):**
   - Windows: consultar `windows/GUIA_WINDOWS.md` (Sysmon para consolas fantasma, Hayabusa/Chainsaw para `.evtx`, Autoruns).
   - Android: consultar `android/GUIA_ANDROID.md` (extraer APK sospechoso con `adb pull` sin borrarlo, analizar en VirusTotal/MobSF, o correr `mvt-android`).
