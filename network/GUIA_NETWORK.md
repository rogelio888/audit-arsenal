# Guía de Auditoría de Red Wi-Fi — Protección contra Ataques en LAN

Cuando te conectas a una red Wi-Fi (pública, compartida o incluso doméstica comprometida), otros dispositivos en la misma subred pueden intentar interceptar tu tráfico o atacar puertos abiertos de tu equipo.

---

## 1. Ejecutar el análisis (solo lectura)

```powershell
powershell -ExecutionPolicy Bypass -File .\network\audit-network.ps1
```

*(Si no quieres hacer el ping rápido a la subred `/24` y solo ver tu tabla ARP actual, usa `-SkipSubnetScan`).*

---

## 2. Cómo interpretar el reporte

1. **Sección 1 — Seguridad del Wi-Fi y Perfil:**
   - **Cifrado:** Debe ser `WPA2` o `WPA3`. Si dice `Open` / `Abierta` o `WEP`, cualquiera en el aire puede capturar tráfico no cifrado.
   - **Perfil de Red:** En cualquier Wi-Fi compartida o desconocida, Windows debe mostrar **`Public`**. Si está en **`Private`**, Windows expone descubrimiento de red y carpetas compartidas a los demás dispositivos del Wi-Fi.
2. **Sección 3 — Dispositivos conectados y ARP Spoofing (MITM):**
   - **Alerta de MAC duplicada:** Si ves dos IPs distintas (sobre todo una IP cualquiera y la del **Gateway/Router**) con la **misma dirección MAC**, es un indicador clásico de **ARP Spoofing / Man-in-the-Middle** (alguien en el Wi-Fi está interceptando el tráfico entre tu PC y el router).
   - **Dispositivos desconocidos:** Revisa la tabla de IPs y MACs; si estás en tu casa y ves dispositivos extraños, verifica en el panel de tu router y cambia la contraseña del Wi-Fi.
3. **Sección 4 — Exposición de tu equipo:**
   - **Firewall:** Los 3 perfiles (`Domain`, `Private`, `Public`) deben estar **Activos**.
   - **Puertos de riesgo (`445` SMB, `3389` RDP, `22` SSH, `5985` WinRM):** Si escuchan en `0.0.0.0` y el perfil de red es `Private` o el Firewall está apagado, otro usuario del mismo Wi-Fi puede intentar conectarse o explotar credenciales.

---

## 3. Medidas rápidas si estás en un Wi-Fi no confiable
- Cambia el perfil de la red en Windows a **Red Pública**.
- Activa una **VPN confiable** para cifrar todo tu tráfico frente a ataques MITM / DNS spoofing.
- Desactiva compartir archivos e impresoras si no lo necesitas.
