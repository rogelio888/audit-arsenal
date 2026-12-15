# Audit Arsenal — Centro de Auditoría Forense (Windows & Android)

Kit abierto de diagnóstico, caza de amenazas (*threat hunting*) y triaje forense en modo **solo lectura** para analizar cualquier laptop Windows o teléfono Android ante síntomas como:
- Ventanas de consola / PowerShell que parpadean por microsegundos y roban el foco.
- Procesos desconocidos, servicios ocultos, alto consumo de CPU/batería o persistencia.
- Apps sospechosas, permisos abusivos (Accesibilidad, Administrador, Overlay) o APKs instalados fuera de Play Store.

> **Alcance:** Esta herramienta está diseñada para **recolección de evidencia, detección de persistencia, malware y spyware** sin modificar el sistema. No reemplaza un escáner de vulnerabilidades (CVEs) ni un análisis antivirus completo.

---

## Estructura del Repositorio

```text
audit-arsenal/
├── README.md                  <- Esta guía principal
├── AI_AUDIT.md                <- Prompt e instrucciones para que una IA audite por ti
├── REPOSITORIOS.md            <- Catálogo de herramientas open-source (DFIR / Mobile)
├── LICENSE                    <- Licencia MIT
├── reports/                   <- Reportes generados localmente (ignorado por Git)
├── windows/
│   ├── audit-windows.ps1      <- Script de auditoría forense en Windows (solo lectura)
│   └── GUIA_WINDOWS.md        <- Paso a paso + Sysmon + Hayabusa + Chainsaw + Autoruns
├── android/
│   ├── audit-android.ps1      <- Script de auditoría por ADB USB o Wi-Fi (solo lectura)
│   └── GUIA_ANDROID.md        <- Paso a paso ADB + MVT + MobSF + extracción de APKs
└── network/
    ├── audit-network.ps1      <- Script de auditoría Wi-Fi, vecinos LAN, ARP Spoofing y puertos
    └── GUIA_NETWORK.md        <- Guía de interpretación (MITM, Perfil Público, Firewall)
```

---

## Modo Automático con IA (1 solo comando)

Si usas un asistente de IA con acceso a terminal (Antigravity, Claude Code, Cursor, Codex, Copilot, etc.), no necesitas memorizar comandos. Clona el repo, ábrelo con tu IA y dile:

```text
Lee AI_AUDIT.md y haz una auditoría completa de mi equipo en modo solo lectura.
```

La IA ejecutará el script correspondiente, leerá el reporte generado en `reports/` y te entregará un resumen con semáforo de riesgo y próximos pasos seguros. Revisa [AI_AUDIT.md](AI_AUDIT.md) para más detalles.

---

## Requisitos Previos e Instalación

```powershell
git clone https://github.com/rogelio888/audit-arsenal.git
cd audit-arsenal
```

- **Para Windows:** Windows 10/11 con PowerShell 5.1+ (ejecutar como **Administrador** permite leer también exclusiones de Windows Defender y todos los logs).
- **Para Android:** Tener instalado **Android Platform Tools (`adb.exe`)** en el `PATH` (o en `C:\Android\platform-tools\adb.exe`) y activar **Depuración por USB** o **Depuración inalámbrica** en el teléfono.

---

## Inicio Rápido (Manual)

### 1. Auditar una Laptop Windows (1 minuto)
Abre PowerShell (idealmente como **Administrador**) desde la raíz del repositorio y ejecuta:

```powershell
powershell -ExecutionPolicy Bypass -File .\windows\audit-windows.ps1 -Hours 24
```

El script analiza estado y exclusiones de Windows Defender, logs de PowerShell (`4104`/`4103`/`4100`), tareas programadas no-Microsoft, persistencia WMI, claves `Run`/`Startup`, procesos en rutas de usuario/Temp, servicios en rutas sospechosas, firmas digitales y conexiones TCP activas, guardando un reporte en `reports/`.

Para interpretar los hallazgos o cazar consolas fantasma con Sysmon/Hayabusa, sigue [windows/GUIA_WINDOWS.md](windows/GUIA_WINDOWS.md).

### 2. Auditar un Teléfono Android por ADB (USB o Wi-Fi)
Con **Depuración por USB** o **Depuración inalámbrica** activa:

```powershell
# Por USB:
powershell -ExecutionPolicy Bypass -File .\android\audit-android.ps1

# O por Wi-Fi (Depuración inalámbrica):
powershell -ExecutionPolicy Bypass -File .\android\audit-android.ps1 -Target "192.168.1.X:4XXXX"
```

Para vincular por Wi-Fi, extraer APKs sospechosos o correr MVT/MobSF, sigue [android/GUIA_ANDROID.md](android/GUIA_ANDROID.md).

### 3. Auditar la Red Wi-Fi Actual (Dispositivos, ARP Spoofing y Puertos Abiertos)
Para ver qué dispositivos están conectados a tu mismo Wi-Fi, detectar posible **ARP Spoofing (MITM)** y revisar si tu PC expone puertos o carpetas compartidas:

```powershell
powershell -ExecutionPolicy Bypass -File .\network\audit-network.ps1
```

Para interpretar alertas de red o protegerte en Wi-Fi públicos, sigue [network/GUIA_NETWORK.md](network/GUIA_NETWORK.md).

---

## Regla de Oro en Auditorías
1. **Primero recolecta evidencia (solo lectura), luego actúa:** no borres archivos, tareas ni apps antes de saber qué las creó.
2. **En Windows con ventanas fantasma:** el Event ID `4104` de PowerShell y **Sysmon (Event ID 1)** son la prueba definitiva porque registran exactamente qué proceso padre lanzó la consola y con qué argumentos.
3. **En Android contra spyware/stalkerware:** revisa siempre en este orden: **Servicios de Accesibilidad → Device Admins → Notification Listeners → APKs sin `com.android.vending` → `REQUEST_INSTALL_PACKAGES`**.
4. **Arsenal complementario:** consulta [REPOSITORIOS.md](REPOSITORIOS.md) para integrar herramientas avanzadas como Hayabusa, Chainsaw, Sysmon, MVT y MobSF.
