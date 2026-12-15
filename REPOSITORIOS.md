# Repositorios de GitHub Analizados (Windows & Android DFIR)

Todos los repositorios listados aquí fueron verificados en GitHub como proyectos reales y referentes de la comunidad Blue Team / DFIR.

---

## 1. Arsenal para Laptops / Windows (Malware, Procesos, Consolas Fantasma)

| Repositorio | Estrellas | Qué resuelve | Cuándo usarlo |
|---|---:|---|---|
| [Yamato-Security/hayabusa](https://github.com/Yamato-Security/hayabusa) | 3,567 | Cazador ultrarrápido de logs `.evtx` basado en reglas **Sigma** (genera línea de tiempo de eventos sospechosos). | Cuando sospechas ejecución de PowerShell ofuscado (`-EncodedCommand`), tareas maliciosas o compromiso previo. |
| [WithSecureOpenSource/chainsaw](https://github.com/WithSecureOpenSource/chainsaw) | 3,784 | Búsqueda forense en `.evtx`, `$MFT`, Shimcache y Amcache en Rust. | Para buscar artefactos forenses rápidos en toda la máquina sin instalar agentes. |
| [SwiftOnSecurity/sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config) | 5,770 | Configuración estándar de **Sysmon** (Sysinternals) para registrar cada proceso creado (`Event ID 1`), conexiones de red (`Event ID 3`) y cambios en registro. | **Imprescindible** cuando una terminal se abre por microsegundos y desaparece: Sysmon guarda el proceso padre y la línea de comandos exacta. |
| [sans-blue-team/DeepBlueCLI](https://github.com/sans-blue-team/DeepBlueCLI) | 2,463 | Módulo PowerShell de SANS que inspecciona `Security`, `System`, `Application` y `PowerShell` buscando comandos sospechosos y persistencia. | Análisis rápido directo en PowerShell sin binarios externos. |
| [Velocidex/velociraptor](https://github.com/Velocidex/velociraptor) | 4,621 | Plataforma DFIR avanzada con lenguaje VQL para inspección en vivo de procesos, memoria, registro y archivos. | Auditorías profundas de equipos corporativos o respuesta a incidentes avanzada. |

### Instalación sugerida de herramientas Windows
Si quieres instalar las dos herramientas estrella de eventos (`hayabusa` y `sysmon-config`):
```powershell
# 1. Crear carpeta de herramientas externas dentro de audit-arsenal/tools
mkdir ".\tools" -Force

# 2. Clonar sysmon-config y DeepBlueCLI (PowerShell puro)
git clone https://github.com/SwiftOnSecurity/sysmon-config.git ".\tools\sysmon-config"
git clone https://github.com/sans-blue-team/DeepBlueCLI.git ".\tools\DeepBlueCLI"
```
*(Para **Hayabusa** y **Chainsaw**, descarga su `.zip` compilado desde la pestaña **Releases** de sus repositorios en GitHub).*

---

## 2. Arsenal para Teléfonos Android (ADB, Spyware, APKs)

| Repositorio | Estrellas | Qué resuelve | Cuándo usarlo |
|---|---:|---|---|
| [mvt-project/mvt](https://github.com/mvt-project/mvt) | 16,394 | **Mobile Verification Toolkit** (Amnesty Tech): analiza Android (vía ADB/backup) e iOS buscando indicadores de spyware/stalkerware (IOCs STIX2). | Cuando sospechas espionaje avanzado, stalkerware o quieres verificar un teléfono contra bases de IOCs reales. |
| [MobSF/Mobile-Security-Framework-MobSF](https://github.com/MobSF/Mobile-Security-Framework-MobSF) | 22,531 | Analizador estático y dinámico todo-en-uno para archivos `.apk` / `.ipa` (detecta permisos ocultos, URLs de C2, trackers y código malicioso). | Cuando encuentras un `.apk` sospechoso en un teléfono, lo extraes con `adb pull` y quieres destriparlo por dentro. |
| [ev-flow/quark-engine](https://github.com/ev-flow/quark-engine) | 1,756 | Motor de puntuación de comportamiento malicioso en APKs Android basado en grafos de llamadas. | Para evaluar automáticamente el nivel de riesgo de un APK sospechoso desde terminal. |
| [DouglasFreshHabian/AndroidForensics](https://github.com/DouglasFreshHabian/AndroidForensics) | 564 | Extractor forense automatizado por ADB (info del dispositivo, apps, registros del sistema). | Para recolección rápida automatizada en investigaciones. |

### Instalación de MVT (requiere Python 3.10+)
```powershell
pip install mvt
# Descargar indicadores públicos de amenazas (IOCs):
mvt-android download-iocs
# Ejecutar chequeo completo por ADB:
mvt-android check-adb -o ".\reports\mvt-output"
```
