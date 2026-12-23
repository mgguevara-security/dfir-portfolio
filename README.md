\# Investigación de Incidente (DFIR): Explotación RCE en Servidor IIS / ASP.NET



\- \*\*Tipo de documento:\*\* Informe Técnico de Análisis Forense y Respuesta a Incidentes (Write-up)

\- \*\*Escenario:\*\* SANS DFIR Challenge — Compromiso de servidor web Windows IIS (`TWIIST-WEB01`)

\- \*\*Rol:\*\* Analista SOC / DFIR

\- \*\*Fecha del incidente:\*\* 11–12 de diciembre de 2026

\- \*\*Severidad:\*\* Crítica (CVSS 9.8 — CVE-2026-142748)



\---



\## 1. Resumen Ejecutivo



\- \*\*Antecedentes / Detección:\*\* El 12 de diciembre de 2026, el equipo de Atención al Cliente reportó una compra anómala de un producto de alto valor (`Rocket NOVA-27`) con un descuento del 50%, utilizando un código promocional no emitido oficialmente en la plataforma de comercio electrónico TwIISt (`TWIIST-WEB01`).

\- \*\*Alcance de la investigación:\*\* Se asumió el triaje y análisis forense a partir de las notas de traspaso del turno anterior y los artefactos recolectados del servidor afectado:

&#x20; - Registros de acceso HTTP del proxy inverso (`edge-access.log.txt`)

&#x20; - Eventos de creación de procesos (`process-creation.csv` — Sysmon EID 1)

&#x20; - Archivos temporales compilados de ASP.NET (`aspnet-temp-files.txt`)

&#x20; - Configuración del sitio (`web.config`) y resumen del host (`host-summary.txt`)

\- \*\*Objetivos del análisis:\*\* Identificar el origen del ataque (IP), reconstruir la línea de tiempo unificando zonas horarias, determinar el vector de entrada y la vulnerabilidad explotada, identificar los activos exfiltrados y proponer medidas de remediación para mitigar la brecha.

\- \*\*Hallazgo principal:\*\* Exfiltración no autorizada de archivos desde `C:\\ProgramData\\TwIISt` (incluyendo cupones promocionales) mediante inyección de código Visual Basic (.NET) compilado dinámicamente in-process por IIS (`w3wp.exe` → `vbc.exe`), aprovechando la vulnerabilidad crítica \*\*CVE-2026-142748\*\* (CVSS 9.8, CWE-94) y configuraciones inseguras en `web.config` (`requestPathInvalidCharacters=""`, compilación en VB y ausencia de `targetFramework`).



\---



\## 2. Metodología y Hallazgos Técnicos



\### A. Punto de Partida y Triaje Inicial



La investigación comenzó a partir de tres alertas de monitoreo que correlacionaban una solicitud anómala al archivo de cupones, actividad inusual en el árbol de procesos de IIS y la compilación dinámica de un ensamblado sospechoso en ASP.NET:



\- \*\*EVT-01 (EDGE-PROXY — ALTO):\*\* Solicitud anómala al archivo de cupones que coincidió con tráfico de compradores externo al habitual.

\- \*\*EVT-02 (SYSMON-EID1 — MED):\*\* Anomalía en el árbol de procesos detectada en `TWIIST-WEB01` durante la ventana del 12 de diciembre.

\- \*\*EVT-03 (IIS-COMPILE — ALTO):\*\* Escritura de información dinámica inesperada de `App\_Web\_\*.dll` en la carpeta temporal de ASP.NET.


!\[Panel de alertas iniciales EVT-01, EVT-02 y EVT-03](05\_alertas\_triaje.png)



Durante el filtrado de las \~3,500 líneas del registro web (`edge-access.log.txt`), se descartó tráfico normal y escaneos ruidosos para aislar la intrusión real:



| Origen | Actividad observada | Clasificación |

|---|---|---|

| `198.51.100.114` | Escáner automatizado (`zgrab/0.x`) buscando respaldos genéricos (`/backup.zip`), generando únicamente errores `404 Not Found` | Ruido de Internet — Descartado |

| `198.51.100.201` | Enumeración manual mediante `curl/7.88.1` intentando explotar Path Traversal en `/order-archive.aspx` (`09:12:46 UTC`). Logró leer `web.config`, pero no concretó la exfiltración del archivo de cupones | Reconocimiento fallido — Descartado como vector principal |

| `198.51.100.161`, `198.51.100.135` | Sesiones de clientes reales utilizando navegadores estándar en flujos habituales (`/redeem`, `/api/customer/wishlist`) | Tráfico legítimo |

| `203.0.113.77` | Inyección de payload en rutas `WinSxS`, pruebas de validación `NEMESIIS` y exfiltración final `200 OK` (`163,382` bytes) | \*\*Ataque confirmado\*\* |



\### B. Identificación del Ataque Real y Correlación Horaria (UTC vs. Local)



Un punto crítico de la investigación fue detectar la diferencia horaria entre las fuentes de evidencia:

\- Los logs del proxy (`edge-access.log.txt`) están en \*\*UTC\*\*.

\- El servidor `TWIIST-WEB01` opera en zona horaria de \*\*Alaska (UTC-09:00)\*\*, confirmado mediante `systeminfo` (`(UTC-09:00) Alaska`).



Correlación de eventos:

1\. \*\*Exfiltración en el Proxy (`03:41:55 UTC` del `12/12/2026`):\*\*

&#x20;  La dirección IP `203.0.113.77` realizó intentos previos (`404`) probando rutas hacia `WinSxS`, ejecutó pruebas de validación con la cadena `NEMESIIS` (`NEMESIIS-I` / `NEMESIIS-`) y luego lanzó la petición `GET` que devolvió `200 OK` con un tamaño de respuesta de \*\*163,382 bytes\*\* (el único paquete de gran tamaño del día).

!\[Extracto de edge-access.log.txt con exfiltración HTTP 200 y uso de /redeem](06\_edge\_access\_log.png)



2\. \*\*Compilación en Disco (`18:41:54 Local` del `11/12/2026`):\*\*

&#x20;  Al convertir `03:41:54/55 UTC` a la hora local del servidor (`UTC-09:00`), la petición coincidió exactamente con la compilación dinámica del ensamblado `App\_Web\_fch36zk3.dll` en la carpeta temporal de ASP.NET:

&#x20;  - Ruta: `C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\Temporary ASP.NET Files\\root\\e22c2559\\92c7e946\\App\_Web\_fch36zk3.dll`

!\[Salida PowerShell mostrando App\_Web\_fch36zk3.dll y el señuelo App\_Web\_76bbz18h.dll](01\_aspnet\_temp\_files.png)



&#x20;  - Fecha local: `12/11/2026 6:41:54 PM` (6,144 bytes) ↔ `12/12/2026 03:41:54 UTC`.

&#x20;  - Se descartó `App\_Web\_76bbz18h.dll` (`12/12/2026 3:41:54 AM` local ↔ `12:41:54 UTC`, 6,656 bytes), compilado 9 horas después, que actuaba como \*\*señuelo (\*decoy\*)\*\* para analistas que no convierten zona horaria.



\### C. Análisis de Vulnerabilidad, Configuración, Payload y Telemetría de Procesos



\- \*\*Vulnerabilidad explotada:\*\*

&#x20; Al cruzar la versión de `System.Web.dll` (`4.8.9344.0`, obtenida de `host-summary.txt`) con los boletines de seguridad recientes, se confirmó que el servidor era vulnerable a \*\*CVE-2026-142748\*\* — \*Vulnerabilidad de ejecución remota de código en .NET Framework\*:

&#x20; - \*\*CVSS 3.1:\*\* `9.8` (\*\*Crítico\*\*) — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:F/RL:O/RC:C`

&#x20; - \*\*CWE-94:\*\* Control inadecuado de la generación de código ("inyección de código")

&#x20; - \*\*Publicación:\*\* `2026-12-08` (Microsoft CNA / CISA-ADP)

!\[Ficha oficial CVE-2026-142748](02\_cve\_2026\_142748.png)

!\[Resumen del host TWIIST-WEB01, zona horaria Alaska y versión de System.Web.dll](04\_host\_summary.png)





\- \*\*Configuración insegura en `web.config`:\*\*

&#x20; El sitio operaba con compilación en Visual Basic (`defaultLanguage="vb"`) y carecía del atributo `targetFramework` en `<httpRuntime>`, manteniendo activo el manejo de rutas heredadas:

&#x20; ```xml

&#x20; <system.web>

&#x20;   <httpRuntime maxRequestLength="8192" requestPathInvalidCharacters="" />

&#x20;   <compilation defaultLanguage="vb" debug="false" />

&#x20;   <customErrors mode="Off" />

&#x20;   <sessionState mode="InProc" />

&#x20; </system.web>

&#x20; ```

!\[Configuración vulnerable en web.config](03\_web\_config.png)



&#x20; Adicionalmente, las reglas de `rewrite` redirigían `/redeem` hacia `http://172.28.0.1:9100/redeem` y rutas dinámicas `^(api/.\*|ws/.\*)$` hacia `http://127.0.0.1:5000/{R:0}`.

&#x20; - `requestPathInvalidCharacters=""` eliminaba las restricciones por defecto sobre caracteres inválidos en rutas.

&#x20; - `defaultLanguage="vb"` habilitaba la compilación dinámica en Visual Basic.

&#x20; - `customErrors mode="Off"` facilitaba la depuración y exposición de detalles de error.



\- \*\*Mecanismo de explotación y Payload decodificado:\*\*

&#x20; Abusando de sesiones sin cookies `/(X(A))/` y normalización de rutas hacia `C:\\Windows\\WinSxS\\...\\default.aspx` (ensamblado `aspnet\_webadmin\_...`), el atacante inyectó código Visual Basic codificado en URL-encoding. Al decodificar la solicitud HTTP, se recuperó la carga útil:

&#x20; ```vb

&#x20; For Each f In IO.Directory.GetFiles(Replace("C:.ProgramData.TwIISt",".",ChrW(92)),ChrW(42),1):r.WriteFile(f):Next

&#x20; ```

&#x20; - `Replace(..., ".", ChrW(92))`: `ChrW(92)` corresponde a `\\`, resolviendo la ruta `C:\\ProgramData\\TwIISt`.

&#x20; - `ChrW(42)` corresponde a `\*`, recorriendo todos los archivos del directorio.

&#x20; - El tercer argumento `1` corresponde a `SearchOption.AllDirectories` (recursivo).

&#x20; - `r.WriteFile(f)` escribe el contenido de cada archivo directamente en la respuesta HTTP (`Response`), exfiltrando los archivos en un único paquete de `163,382` bytes.



\- \*\*Telemetría de procesos (`process-creation.csv` — Sysmon Event ID 1):\*\*

!\[Eventos Sysmon EID 1 mostrando compilación vbc.exe y cvtres.exe](07\_sysmon\_eid1\_process\_creation\_vbc.png)



&#x20; La revisión de los eventos de Sysmon en `TWIIST-WEB01` confirmó la compilación dinámica en Visual Basic dentro del contexto de la aplicación y descartó ejecución de consolas externas o movimiento lateral:

&#x20; - \*\*`2026-12-12 03:41:08.319 UTC`\*\* — Usuario `IIS APPPOOL\\DefaultAppPool`, PID `5392`: `C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\vbc.exe /noconfig @ C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\Temporary ASP.NET Files\\root\\e22c2559\\92c7e946\\hzcxva3p.cmdline` + PID `8612` (`cvtres.exe`). Intento previo de compilación.

&#x20; - \*\*`2026-12-12 03:41:53.993 UTC`\*\* — Usuario `IIS APPPOOL\\DefaultAppPool`, PID `9008`: `vbc.exe /noconfig @ ...\\e22c2559\\92c7e946\\fch36zk3.cmdline` + \*\*`2026-12-12 03:41:54.184 UTC`\*\* PID `7172` (`cvtres.exe /NOLOGO /READONLY /MACHINE:IX86 ...`). Origina el ensamblado malicioso `App\_Web\_fch36zk3.dll`, exactamente 2 segundos antes de la exfiltración HTTP (`03:41:55 UTC`).

&#x20; - \*\*`2026-12-12 12:41:54.242 UTC`\*\* — Usuario `IIS APPPOOL\\DefaultAppPool`, PID `9232`: `vbc.exe /noconfig @ ...\\76bbz18h.cmdline` + PID `6656` (`cvtres.exe`). Origina el ensamblado señuelo `App\_Web\_76bbz18h.dll` (9 horas después en hora local).

&#x20; - \*\*Ausencia de comandos externos / movimiento lateral:\*\* No se observa ejecución de `cmd.exe` ni PowerShell malicioso desde `w3wp.exe`. La única ejecución de PowerShell registrada (`2026-12-12 08:07:38.935 UTC`, PID `9440`) corresponde a `powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\\Ops\\rotate-logs.ps1`, una tarea legítima de rotación de logs.

&#x20; - \*\*Actividad administrativa paralela:\*\* El `2026-12-12 12:39:35.095 UTC`, el usuario `TWIIST-WEB01\\frostbyte-admin` (PID `2540`) ejecutó `"C:\\Windows\\system32\\NOTEPAD.EXE" "C:\\inetpub\\wwwroot\\order-archive.aspx"`, actividad administrativa legítima a validar, no relacionada con el vector RCE.



\### D. Impacto y Activos Exfiltrados



\- \*\*Directorio comprometido:\*\* `C:\\ProgramData\\TwIISt`

\- \*\*Volumen exfiltrado:\*\* `163,382` bytes en una única respuesta HTTP `200 OK` desde `203.0.113.77` (`03:41:55 UTC`).

\- \*\*Impacto de negocio:\*\* La extracción de los archivos de cupones permitió al atacante obtener códigos promocionales no emitidos y posteriormente abusar del endpoint `/redeem` (`03:43:14–03:43:24 UTC`, múltiples respuestas `200 OK` de `147` bytes), facilitando la compra fraudulenta de `Rocket NOVA-27` con 50% de descuento.



\---



\## 3. Línea de Tiempo Unificada



| Fecha/Hora UTC | Fecha/Hora Local (UTC-09:00 Alaska) | Evento |

|---|---|---|

| 09/12/2026 11:11:36 | 09/12/2026 02:11:36 | Arranque del servidor `TWIIST-WEB01` |

| 11/12/2026 17:42:43 | 11/12/2026 08:42:43 | `vbc.exe` PID `2568` compila `1sdazwy9.cmdline` (actividad previa/legítima de app) |

| 11/12/2026 17:43:29 | 11/12/2026 08:43:29 | `cvtres.exe` PID `7708` (`1sdazwy9` recursos) |

| 12/12/2026 03:40:55 | 11/12/2026 18:40:55 | `203.0.113.77` prueba payload `NEMESIIS-I` → `404` |

| 12/12/2026 03:41:02 | 11/12/2026 18:41:02 | Segundo intento `NEMESIIS-I` (`MachineName`) → `404` |

| 12/12/2026 03:41:08.319 | 11/12/2026 18:41:08.319 | `vbc.exe` PID `5392` compila `hzcxva3p.cmdline` (`DefaultAppPool`) + PID `8612` `cvtres.exe` |

| 12/12/2026 03:41:09 | 11/12/2026 18:41:09 | Tercer intento (`aspnet\_webadmin...4.0.1580.0`) → `404` |

| 12/12/2026 03:41:53.993 | 11/12/2026 18:41:53.993 | `vbc.exe` PID `9008` compila `fch36zk3.cmdline` (`DefaultAppPool`) |

| 12/12/2026 03:41:54.184 | 11/12/2026 18:41:54.184 | `cvtres.exe` PID `7172` empaqueta recursos → `App\_Web\_fch36zk3.dll` (6,144 bytes) |

| 12/12/2026 03:41:55 | 11/12/2026 18:41:55 | `203.0.113.77` `GET` malicioso → `200 OK`, \*\*163,382 bytes\*\* exfiltrados |

| 12/12/2026 03:43:14–24 | 11/12/2026 18:43:14–24 | Múltiples `POST /redeem` desde `203.0.113.77` → `200 OK` (147 bytes) |

| 12/12/2026 08:07:38.935 | 11/12/2026 23:07:38.935 | Tarea legítima `powershell.exe` PID `9440` (`C:\\Ops\\rotate-logs.ps1`) |

| 12/12/2026 09:12:46 | 12/12/2026 00:12:46 | Reconocimiento fallido `198.51.100.201` (`/order-archive.aspx`) |

| 12/12/2026 12:39:35.095 | 12/12/2026 03:39:35.095 | `frostbyte-admin` PID `2540` abre `order-archive.aspx` en Notepad |

| 12/12/2026 12:41:54.242 | 12/12/2026 03:41:54.242 | `vbc.exe` PID `9232` compila `76bbz18h.cmdline` + PID `6656` `cvtres.exe` → `App\_Web\_76bbz18h.dll` (señuelo) |



\---



\## 4. Indicadores de Compromiso (IoCs)



\- \*\*IP atacante:\*\* `203.0.113.77`

\- \*\*User-Agent malicioso:\*\* `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36`

\- \*\*Patrones HTTP:\*\* `/(X(A))/`, rutas normalizadas hacia `.../WinSxS/x86\_netfx4-aspnet\_webadmin\_.../default.aspx`, cadena de validación `NEMESIIS` / `NEMESIIS-I`

\- \*\*Ensamblado malicioso compilado:\*\* `App\_Web\_fch36zk3.dll` (`6,144` bytes, `root\\e22c2559\\92c7e946`)

\- \*\*Ensamblado señuelo:\*\* `App\_Web\_76bbz18h.dll` (`6,656` bytes, `root\\e22c2559\\92c7e946`)

\- \*\*Directorio exfiltrado:\*\* `C:\\ProgramData\\TwIISt`

\- \*\*Vulnerabilidad:\*\* `CVE-2026-142748` (`System.Web.dll` versión `4.8.9344.0`, CVSS 9.8, CWE-94)



\---



\## 5. Remediación y Mitigación



\### Contención y Erradicación (Corto plazo)

1\. Aislar `TWIIST-WEB01` de la red o bloquear `203.0.113.77` en el proxy inverso/edge/WAF.

2\. Revocar y rotar todos los cupones promocionales almacenados en `C:\\ProgramData\\TwIISt`; auditar y cancelar la orden fraudulenta de `Rocket NOVA-27`.

3\. Eliminar los artefactos de compilación temporal (`App\_Web\_fch36zk3.dll`, `fch36zk3.cmdline`, `hzcxva3p.cmdline` y carpetas asociadas) y verificar la integridad de `C:\\inetpub\\wwwroot`.

4\. Rotar credenciales y secretos que pudieran residir en `C:\\ProgramData\\TwIISt` o `web.config`.



\### Corrección de Vulnerabilidad y Hardening (Mediano plazo)

1\. Aplicar el parche de seguridad de Microsoft para \*\*CVE-2026-142748\*\* y actualizar .NET Framework por encima de `4.8.9344.0`.

2\. Corregir `web.config`:

&#x20;  - Restaurar `requestPathInvalidCharacters` a los valores seguros por defecto.

&#x20;  - Definir explícitamente `targetFramework="4.8"` en `<httpRuntime>`.

&#x20;  - Cambiar `defaultLanguage` a C# si no se requiere VB o precompilar el sitio.

&#x20;  - Cambiar `customErrors` a `mode="On"` o `RemoteOnly`.

3\. Aplicar principio de mínimo privilegio a la identidad del `DefaultAppPool` y restringir permisos de escritura en `Temporary ASP.NET Files` y `C:\\ProgramData\\TwIISt`.

4\. Implementar reglas WAF para bloquear normalizaciones hacia `WinSxS`, patrones `(X(...))` anómalos y peticiones con payloads codificados sospechosos.



\### Detección y Monitoreo (Largo plazo)

\- Alertas SIEM por compilación dinámica inesperada de `App\_Web\_\*.dll` o ejecución de `vbc.exe`/`cvtres.exe` bajo `IIS APPPOOL\\DefaultAppPool` fuera de ventanas de despliegue.

\- Correlación Sysmon EID 1 en procesos hijo de `w3wp.exe` con solicitudes HTTP anómalas y respuestas de gran tamaño.

\- Sincronización NTP y normalización obligatoria de zonas horarias (UTC) en todas las fuentes de log.



\---





