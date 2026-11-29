# Detections – Escenario 2: Ransomware (BOTS v1)

Este documento recoge las detecciones y búsquedas de threat hunting desarrolladas a partir de la investigación del escenario 2 de BOTS v1. El objetivo es transformar los hallazgos del writeup en lógica de detección reutilizable en Splunk.

## Resumen de detecciones

| ID | Nombre | Fuente principal | Tipo | MITRE ATT&CK |
|---|---|---|---|---|
| DET-001 | Suspicious Office Application Process Chain | Sysmon | Detección de comportamiento | T1204.002 – Malicious File |
| DET-002 | Suspicious VBScript Execution | Sysmon | Detección de ejecución de scripts | T1059.005 – Visual Basic |
| DET-003 | Suspicious Registry Run Key Modification | Windows Registry / Sysmon | Detección de persistencia | T1547.001 – Registry Run Keys / Startup Folder |
| DET-004 | Suspicious High-Volume Network Share Access | Windows Security Logs | Detección de comportamiento | No asignada: el acceso masivo a un recurso compartido no demuestra por sí solo una técnica de movimiento lateral |
| HUNT-001 | Ransomware Impact and Ransom Note Artifacts | Windows Security Logs / Sysmon | Búsqueda de threat hunting | T1486 – Data Encrypted for Impact (actividad compatible, sin cifrado confirmado) |

---

## DET-001 – Suspicious Office Application Process Chain

### Descripción
Identifica la creación de procesos sospechosos iniciados por aplicaciones de Office, especialmente cuando Microsoft Word ejecuta intérpretes de comandos o scripts.

### Objetivo
Detectar posibles documentos maliciosos que utilicen macros u otros mecanismos para iniciar comandos y ejecutar código en el sistema.

### Fuente de datos
- Índice: `botsv1` (adaptar al entorno).
- Sourcetype: `XmlWinEventLog` (Sysmon).
- Evento: `EventCode=1` – Process Create.
- Campos: `Image`, `ParentImage`, `CommandLine`, `ProcessId`, `ParentProcessId`, `User`, `host`, `_time`.

### Lógica de detección
Busca procesos como `cmd.exe`, `wscript.exe` o `powershell.exe` cuyo proceso padre sea una aplicación de Office, como `WINWORD.EXE`.

### Evidencia del escenario
En `we8105desk` se identificó una cadena de ejecución que comenzaba con `WINWORD.EXE` y continuaba con `cmd.exe` y `wscript.exe`. Esta actividad se produjo durante la ejecución del documento `Miranda_Tate_unveiled.dotm`.

### MITRE ATT&CK
- **T1204.002 – Malicious File.** Aplicable al escenario de ejecución de un archivo malicioso por parte del usuario. La cadena de procesos observada es coherente con la ejecución del documento investigado.

---

## DET-002 – Suspicious VBScript Execution

### Descripción
Detecta la ejecución de scripts VBScript mediante `wscript.exe`, prestando especial atención a scripts ubicados en directorios de usuario o asociados a procesos sospechosos.

### Objetivo
Identificar la ejecución de scripts que puedan utilizarse para descargar malware, ejecutar comandos o realizar otras acciones maliciosas.

### Fuente de datos
- Índice: `botsv1` (adaptar al entorno).
- Sourcetype: `XmlWinEventLog` (Sysmon).
- Evento: `EventCode=1` – Process Create.
- Campos: `Image`, `ParentImage`, `CommandLine`, `ProcessId`, `ParentProcessId`, `User`, `host`, `_time`.

### Lógica de detección
Busca la creación de procesos `wscript.exe` y analiza su línea de comandos para identificar la ejecución de archivos `.vbs`. Es especialmente relevante cuando el proceso procede de una aplicación de Office o de otro proceso no habitual.

### Evidencia del escenario
En `we8105desk` se observó la ejecución de `20429.vbs` mediante `wscript.exe`, dentro de la cadena de procesos iniciada por `WINWORD.EXE`. También se identificó posteriormente la ejecución de `# DECRYPT MY FILES #.vbs`.

### MITRE ATT&CK
- **T1059.005 – Visual Basic.** Corresponde al uso de VBScript como intérprete para ejecutar comandos o código malicioso.

---

## DET-003 – Suspicious Registry Run Key Modification

### Descripción
Identifica modificaciones en claves del Registro de Windows utilizadas para ejecutar programas automáticamente durante el inicio de sesión.

### Objetivo
Detectar posibles mecanismos de persistencia que permitan a un programa malicioso ejecutarse de nuevo tras el inicio de sesión del usuario.

### Fuente de datos
- Índice: `botsv1` (adaptar al entorno).
- Sourcetype: `WinRegistry` y/o eventos Sysmon disponibles.
- Campos: `host`, `user`, `object`, `data`, `_time` (según los campos disponibles).

### Lógica de detección
Busca modificaciones en las claves `CurrentVersion\Run`, `CurrentVersion\RunOnce` y `Policies\Explorer\Run`, prestando atención a valores que apunten a ejecutables ubicados en directorios de usuario o rutas inusuales.

### Evidencia del escenario
En `we8105desk` se identificaron modificaciones realizadas por `121214.tmp` (PID 3828) sobre las claves `Run` y `RunOnce`, creando entradas denominadas `osk` que apuntaban a un ejecutable ubicado en el perfil del usuario. Estos cambios son compatibles con la instalación de un mecanismo de persistencia.

### MITRE ATT&CK
- **T1547.001 – Registry Run Keys / Startup Folder.** Aplicable a la utilización de claves de inicio del Registro para mantener la ejecución tras el inicio de sesión.

---

## DET-004 – Suspicious High-Volume Network Share Access

### Descripción
Detecta volúmenes anómalos de accesos a recursos compartidos de Windows desde un mismo equipo o cuenta de usuario.

### Objetivo
Identificar comportamientos compatibles con la propagación de ransomware a través de recursos compartidos de red, especialmente cuando se produce un número elevado de accesos a archivos en un intervalo reducido de tiempo.

### Fuente de datos
- Índice: `botsv1` (adaptar al entorno).
- Sourcetype: `WinEventLog`.
- Evento: `EventCode=5145` – Detailed File Share.
- Campos: `Source_Address`, `Share_Name`, `Relative_Target_Name`, `Account_Name`, `Access_Mask`, `host`, `_time`.

### Lógica de detección
Agrupa los accesos a recursos compartidos por dirección IP, cuenta y recurso durante intervalos de tiempo. Busca volúmenes elevados de operaciones y nombres de archivos que puedan estar relacionados con ransomware, como extensiones inusuales o archivos asociados a notas de rescate.

### Evidencia del escenario
En `we9041srv` se identificaron 16.904 eventos `EventCode=5145` durante el periodo investigado. De ellos, 16.865 correspondían a accesos de `bob.smith` desde `192.168.250.100` al recurso `\\*\fileshare`.

La investigación identificó 970 nombres de archivo diferentes con extensión `.cerber`. Estos registros muestran actividad sobre los archivos, pero no permiten confirmar por sí solos que todos fueran cifrados.

### MITRE ATT&CK
No se asigna una técnica específica en esta versión. El acceso masivo a un recurso compartido puede ser compatible con una actividad de ransomware, pero los eventos disponibles no demuestran por sí solos el cifrado ni el mecanismo utilizado.

---

## HUNT-001 – Ransomware Impact and Ransom Note Artifacts

### Tipo
Búsqueda de threat hunting / investigación retrospectiva. No se presenta como una detección de cifrado confirmado.

### Descripción
Busca indicadores relacionados con el impacto de ransomware, incluyendo archivos con extensiones sospechosas, notas de rescate y procesos asociados a su apertura o ejecución.

### Objetivo
Identificar posibles evidencias de cifrado de archivos y de creación de notas de rescate, tanto en el equipo afectado como en los recursos compartidos de la organización.

### Fuente de datos
- `WinEventLog`: eventos de acceso a recursos compartidos, especialmente `EventCode=5145`.
- `XmlWinEventLog` (Sysmon): creación de procesos y archivos.
- `WinRegistry`: modificaciones del Registro.
- Campos relevantes: `Relative_Target_Name`, `Share_Name`, `Source_Address`, `Account_Name`, `Image`, `CommandLine`, `TargetFilename`, `_time`.

### Evidencia del escenario
En el recurso compartido de `we9041srv` se identificaron 970 nombres de archivo diferentes con extensión `.cerber`. Además, se localizaron 2.564 referencias a archivos relacionados con la nota `# DECRYPT MY FILES #`, en formatos HTML, TXT, URL y VBS.

En el equipo `we8105desk` se observó que `notepad.exe` abrió `# DECRYPT MY FILES #.txt` a las 18:15:11 y que `wscript.exe` ejecutó `# DECRYPT MY FILES #.vbs` un segundo después.

La investigación también identificó actividad de acceso al recurso compartido desde la cuenta `bob.smith`, compatible con un impacto sobre los archivos compartidos.

No se encontraron eventos Sysmon `EventCode=11` asociados a `osk.exe` que permitieran acreditar directamente la creación o modificación de archivos cifrados en el equipo local. Asimismo, los eventos de acceso al recurso compartido no demuestran por sí solos que los archivos `.cerber` fueran cifrados correctamente.

### MITRE ATT&CK
- **T1486 – Data Encrypted for Impact.** La presencia de extensiones `.cerber` y de notas de rescate es compatible con una actividad de ransomware que busca cifrar datos. No obstante, la evidencia disponible no permite confirmar directamente el cifrado efectivo de todos los archivos identificados.

### Conclusión de la investigación
Se han identificado evidencias consistentes con una infección por ransomware: ejecución de scripts, modificaciones del Registro, comunicaciones de red anómalas, actividad elevada sobre un recurso compartido y presencia de archivos relacionados con la nota de rescate.

La investigación permite documentar actividad compatible con el impacto de Cerber, pero no confirmar de forma independiente el cifrado efectivo de todos los archivos afectados.

---

### Relación con el writeup

Estas detecciones se derivan de los hallazgos documentados en el writeup del escenario 2:

- Ejecución del documento `Miranda_Tate_unveiled.dotm`.
- Cadena de procesos desde `WINWORD.EXE` hasta `cmd.exe` y `wscript.exe`.
- Ejecución de scripts VBScript y actividad asociada a `121214.tmp`.
- Modificaciones de claves del Registro utilizadas para persistencia.
- Comunicaciones UDP anómalas generadas por `osk.exe`.
- Accesos masivos al recurso compartido desde `we8105desk`.
- Presencia de archivos `.cerber` y artefactos relacionados con la nota de rescate.

Las reglas se basan en comportamientos e indicadores observables durante la investigación. No se presupone que cada evento aislado demuestre una infección, persistencia o cifrado completado.