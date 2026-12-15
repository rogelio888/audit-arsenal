# Guía de Auditoría Profunda — Laptops Windows

## Escenario 1: "Se abrió una ventana azul/negra por microsegundos y desapareció"
Cuando una consola aparece y desaparece tan rápido que no alcanzas a leerla:

1. **Ejecuta primero el script local:**
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\windows\audit-windows.ps1 -Hours 6
   ```
   Revisa en el reporte:
   - **Sección 3 (Tareas Programadas):** busca qué tarea tiene `[RECIENTE: HH:mm]` coincidiendo con el minuto exacto del parpadeo y cuyo comando sea `powershell.exe`, `cmd.exe`, `wscript.exe` o `mshta.exe`.
   - **Sección 2 (PowerShell 4104):** muestra scripts con `-WindowStyle Hidden`, `-EncodedCommand`, `Bypass` o descargas.

2. **Si vuelve a ocurrir y no dejó rastro en PowerShell 4104:**
   Instala **Sysmon** (Microsoft Sysinternals) con la plantilla de **SwiftOnSecurity** (`SwiftOnSecurity/sysmon-config`):
   ```powershell
   # Descargar Sysmon de Microsoft Sysinternals y sysmon-config:
   # Ejecutar como Administrador:
   .\Sysmon64.exe -accepteula -i .\tools\sysmon-config\sysmonconfig-export.xml
   ```
   A partir de ese momento, **cualquier** ventana de 1 milisegundo queda grabada para siempre en:
   `Visor de eventos -> Registros de aplicaciones y servicios -> Microsoft -> Windows -> Sysmon -> Operational` (**Event ID 1** = Creación de proceso + `ParentImage` + `CommandLine`).

3. **Caza automática sobre todos los `.evtx` con Hayabusa o Chainsaw:**
   ```powershell
   # Ejemplo con Hayabusa (descargado de Releases):
   .\hayabusa.exe csv-timeline -l -o .\reports\hayabusa-timeline.csv
   ```

## Escenario 2: Sospecha de malware persistente o procesos ocultos
1. Revisa **Sección 4 (WMI Consumers)** y **Sección 5 (Run / Startup)** en `audit-windows.ps1`.
2. Para inspección visual en tiempo real de todo lo que arranca en Windows: descarga **Sysinternals Autoruns** (`Autoruns64.exe` de `learn.microsoft.com/sysinternals`) y activa `Options -> Scan Options -> Check VirusTotal.com`.
3. Para analizar conexiones en vivo: **TCPView** (Sysinternals) o la **Sección 8** de `audit-windows.ps1`.
