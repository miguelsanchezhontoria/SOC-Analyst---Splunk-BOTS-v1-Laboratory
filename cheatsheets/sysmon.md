# Cheatsheet de Sysmon

Chuleta de los eventos de Sysmon (herramienta de Microsoft que registra actividad detallada de procesos, red y archivos) utilizados en el laboratorio. Los eventos se almacenan en el sourcetype `XmlWinEventLog`.

> **Dónde se usaron:** "escenario 1" remite a [`writeup1-Defacement_Web.pdf`](../botsv1/writeups/writeup1-Defacement_Web.pdf) y "escenario 2" a [`writeup2-Ransomware.pdf`](../botsv1/writeups/writeup2-Ransomware.pdf).

## Eventos documentados

| Event ID | Nombre | Qué registra | Esc. |
|---:|---|---|:---:|
| 1 | Process Creation | Creación de un proceso | 1, 2 |
| 2 | File Creation Time Changed | Cambio de la fecha de creación de un archivo | 2 |
| 3 | Network Connection | Conexión de red iniciada por un proceso | 1, 2 |
| 5 | Process Terminated | Finalización de un proceso | 1 |
| 7 | Image Loaded | Carga de un módulo o biblioteca (DLL) | 1 |
| 11 | File Create | Creación de un archivo | 2 (sin resultados) |

Los campos y ejemplos de cada evento se detallan abajo.

## Event ID 1: Process Creation

Registra la creación de un proceso. Permite saber qué ejecutable se inició, con qué argumentos y qué proceso lo lanzó.

| Campo | Qué contiene |
|---|---|
| `Image` | Ruta del ejecutable iniciado |
| `CommandLine` | Línea de comandos utilizada |
| `ParentImage` | Proceso padre que lo inició |
| `ProcessId` | Identificador del proceso (PID) |
| `ParentProcessId` | PID del proceso padre. Permite enlazar cada proceso con el que lo lanzó |
| `ProcessGuid` | Identificador único del proceso, útil para correlacionar sus eventos |
| `ParentProcessGuid` | GUID del proceso padre |
| `User` | Usuario bajo el que se ejecutó |
| `Hashes` | Hashes del ejecutable: SHA1, MD5, SHA256 e IMPHASH. Son la base para buscar el archivo en fuentes externas |

**Aplicación en el escenario 1:** permitió identificar la ejecución de `3791.exe` en `we1149srv`, lanzado por `cmd.exe` bajo la cuenta `NT AUTHORITY\IUSR`. Esta cuenta es la que IIS utiliza para el acceso anónimo, lo que sitúa el origen de la ejecución en el servidor web. Además, el campo `Hashes` proporcionó los indicadores de compromiso del archivo.

**Aplicación en el escenario 2:** fue la base de la reconstrucción del ataque en `we8105desk`:

- Cadena inicial, confirmada por la coincidencia de `ProcessId` y `ParentProcessId`: `WINWORD.EXE` (PID 3756) → `cmd.exe` (PID 3884) → `wscript.exe` (PID 3968), que ejecuta `20429.vbs`.
- La línea de comandos de Word (`WINWORD.EXE /n /f "D:\Miranda_Tate_unveiled.dotm"`) mostró qué documento abrió, desde qué unidad y que lo lanzó `explorer.exe` bajo `bob.smith`.
- Los hijos de `wscript.exe` revelaron `cmd.exe /C START` ejecutando `121214.tmp`, que a su vez lanzó `osk.exe` desde una carpeta con nombre de GUID en `AppData\Roaming`.
- Las líneas de comandos de `osk.exe` mostraron `wmic shadowcopy delete`, `vssadmin delete shadows /all /quiet` y `bcdedit`, además de la apertura de la nota de rescate y el autoborrado con `taskkill` y `del`.
- El campo `Hashes` de `121214.tmp` y `osk.exe` dio el mismo SHA256, lo que indica que son el mismo binario.

## Event ID 2: File Creation Time Changed

Registra que un proceso ha modificado la fecha de creación de un archivo. **No indica que el archivo se haya abierto ni creado.**

**Aplicación en el escenario 2:** apareció al buscar `Miranda_Tate_unveiled.dotm`, con `osk.exe` como proceso y el documento en `TargetFilename` (18:04:32). Se registró pero no se interpretó ni se usó en las conclusiones.

## Event ID 3: Network Connection

Registra las conexiones de red iniciadas por un proceso.

| Campo | Qué contiene |
|---|---|
| `Protocol` | Protocolo de transporte (por ejemplo, TCP o UDP) |
| `Initiated` | Si la conexión la inició el propio proceso (`true`) |
| `SourceIp` / `SourcePort` | Origen de la conexión |
| `DestinationIp` / `DestinationPort` | Destino de la conexión |
| `DestinationHostname` | Nombre resuelto del destino, si está disponible. Es una resolución inversa de la IP, no necesariamente el dominio al que se conectó el proceso |

**Aplicación en el escenario 1:** atribuyó a `3791.exe` una conexión TCP desde `192.168.250.70:63394` hacia `23.22.63.114:3791`, con nombre de destino `ec2-23-22-63-114.compute-1.amazonaws.com`. Se correlacionó mediante el `ProcessGuid` y relaciona el ejecutable con la infraestructura del atacante.

**Aplicación en el escenario 2:**

- `SourceIp` reveló la IP del equipo infectado (`192.168.250.100`).
- `wscript.exe` realizó 2 conexiones TCP/80 en el mismo segundo (17:48:16), poco antes de ejecutarse `121214.tmp`. Con Sysmon no se ve qué se descargó; se cruzó después con `stream:http`.
- `osk.exe` abrió 48.196 conexiones UDP al puerto 6892 hacia 16.384 IPs distintas (un barrido), entre las 17:49:27 y las 18:15:31.
- `121214.tmp` no generó conexiones.
- `DestinationHostname` mostró nombres de resolución inversa (por ejemplo, `dedie73.olfsoft.net` para una IP que `stream:http` identifica como `solidaritedeproximite.org`), lo que confirma que no debe usarse como dominio contactado.

## Event ID 5: Process Terminated

Registra la finalización de un proceso.

**Aplicación en el escenario 1:** apareció entre los eventos asociados al `ProcessGuid` investigado. No se realizó un análisis individual de este evento.

**Escenario 2:** no se utilizó. La finalización de los procesos se dedujo de los comandos `taskkill` registrados en el evento 1.

## Event ID 7: Image Loaded

Registra la carga de módulos o bibliotecas (DLL) dentro de un proceso.

| Campo | Qué contiene |
|---|---|
| `Image` | Proceso que carga el módulo |
| `ImageLoaded` | Ruta del módulo o biblioteca cargada |
| `ProcessId` / `ProcessGuid` | Identificadores del proceso |
| `Hashes` | Hashes del módulo |
| `Signed` / `Signature` | Si el archivo está firmado y datos de la firma |
| `User` | Usuario asociado al proceso |

**Aplicación en el escenario 1:** permitió observar las bibliotecas cargadas por `3791.exe`, como `wsock32.dll` y `mswsock.dll` (relacionadas con comunicaciones de red) y otras bibliotecas del sistema.

**Escenario 2:** no se utilizó.

## Event ID 11: File Create

Registra la creación de archivos. Permitiría saber qué ficheros crea un proceso, y con qué extensión.

| Campo | Qué contiene |
|---|---|
| `Image` | Proceso que crea el archivo |
| `TargetFilename` | Ruta y nombre del archivo creado |

**Aplicación en el escenario 2:** se buscó para `osk.exe` en `we8105desk` con la intención de identificar los archivos cifrados y la nota de rescate. **No devolvió ningún evento.** Se documentó como limitación y no como prueba de que no se crearan archivos; el impacto se estudió desde el servidor de recursos compartidos (ver [`windows-event-ids.md`](windows-event-ids.md), eventos 5140 y 5145).

## Correlación de eventos mediante `ProcessGuid`

El campo `ProcessGuid` relaciona los distintos eventos de Sysmon de un mismo proceso, aunque tengan `EventCode` diferentes. Es la forma de seguir un proceso desde su creación hasta el final de su actividad.

**Flujo de trabajo utilizado:**

1. Buscar el nombre del archivo en todo el índice para localizar eventos relacionados:

   ```spl
   index=botsv1 earliest=0 "<archivo>"
   | table _time host sourcetype EventCode Image TargetFilename CommandLine ParentImage
   | sort 0 _time
   ```

2. Obtener el `ProcessGuid` del evento de creación (ID 1).
3. Resumir qué tipos de evento tiene ese proceso:

   ```spl
   index=botsv1 earliest=0 sourcetype=XmlWinEventLog ProcessGuid="{<GUID>}"
   | stats count by EventCode
   | sort EventCode
   ```

4. Examinar cada tipo de evento relevante: ID 3 para la red, ID 7 para los módulos cargados, etc.

**Resultado en el escenario 1** (`ProcessGuid` `{E500B0EA-A302-57AB-0000-00108D65C301}`):

| Event ID | Tipo de evento | Cantidad |
|---|---|---:|
| 1 | Process Creation | 1 |
| 3 | Network Connection | 1 |
| 5 | Process Terminated | 1 |
| 7 | Image Loaded | 61 |

**Precaución:** para afirmar el orden de los eventos (por ejemplo, creación, conexión de red y finalización) hay que ordenarlos por hora con `| sort 0 _time`. El orden de los códigos en una tabla de recuento no es el orden en que ocurrieron.

## Reconstrucción de una cadena de procesos (escenario 2)

Cuando se quiere saber **quién lanzó a quién**, se compara el `ProcessId` de cada proceso con el `ParentProcessId` del siguiente. Se acota a una ventana corta de tiempo, para que no se confundan PIDs reutilizados.

**Flujo de trabajo utilizado:**

1. Localizar el primer proceso conocido (por ejemplo, Word, a partir del nombre del documento) y anotar su `ProcessId`.
2. Listar los procesos creados en los segundos siguientes con `EventCode=1`, mostrando `ProcessId` y `ParentProcessId`.
3. Pedir los procesos hijos de cada eslabón (`ParentProcessId=<PID>`) hasta cerrar la cadena.

   ```spl
   index=botsv1 host="we8105desk" sourcetype=XmlWinEventLog EventCode=1 ParentProcessId=3968
       earliest="08/24/2016:17:43:00" latest="08/24/2016:18:30:00"
   | table _time Image CommandLine ParentImage ProcessId User
   | sort 0 _time
   ```

**Resultado en el escenario 2:**

| Hora | Proceso (PID) | Lo lanza |
|---|---|---|
| 17:43:12 | `WINWORD.EXE` (3756) | `explorer.exe` |
| 17:43:21 | `cmd.exe` (3884) | `WINWORD.EXE` |
| 17:43:21 | `wscript.exe` (3968) | `cmd.exe` |
| 17:48:21 | `121214.tmp` | `cmd.exe /C START` lanzado por `wscript.exe` |
| 17:48:41 | `osk.exe` (en `AppData\Roaming\{GUID}`) | `121214.tmp` |

Para ver toda la actividad posterior al script en una sola consulta se filtró por procesos que se ejecutan desde o hacia `AppData` o que mencionan `121214.tmp`:

```spl
index=botsv1 earliest="08/24/2016:17:43:00" latest="08/24/2016:19:30:00"
    host="we8105desk" sourcetype=XmlWinEventLog EventCode=1
    (Image="*\\AppData\\*" OR ParentImage="*\\AppData\\*" OR CommandLine="*121214.tmp*")
| table _time Image CommandLine ParentImage ProcessId ParentProcessId Hashes
| sort 0 _time
```

**Nota:** los PID se reutilizan con el tiempo. En ventanas largas es más fiable correlacionar por `ProcessGuid`; en ventanas de pocos segundos, como esta, el PID basta.

## Hashes: cómo usarlos

El campo `Hashes` de un evento de creación de proceso contiene varios valores en una sola cadena, por ejemplo `SHA1=...,MD5=...,SHA256=...,IMPHASH=...`. Para contrastarlos en fuentes externas como VirusTotal, **debe buscarse cada hash por separado**, no la cadena completa ni varios juntos.

Para aislar el SHA256 se puede usar `rex` y comparar varios ejecutables a la vez:

```spl
| rex field=Hashes "SHA256=(?<sha256>[A-F0-9]{64})"
| stats count min(_time) as primera by Image sha256
```

| Escenario | Archivo | Resultado en VirusTotal |
|---|---|---|
| 1 | `3791.exe` | Versión manipulada de ApacheBench (`ab.exe`), con 63 de 68 motores que lo marcan como malicioso |
| 2 | `121214.tmp` y `osk.exe` (mismo SHA256) | Clasificado como Cerber, con 57 de 71 motores que lo marcan como malicioso |

**Observaciones:**

- Si dos archivos con nombres distintos tienen el mismo SHA256, son el mismo binario. Así se vio que `121214.tmp` era la copia inicial del malware y `osk.exe` el mismo contenido ejecutado desde otra ruta.
- Las cifras de detección corresponden al momento de la consulta y pueden variar.

## Sobre el registro de Windows

En este laboratorio los cambios en el registro no se consultaron como eventos de Sysmon, sino a través del sourcetype `WinRegistry`, que incluye el proceso que hace el cambio, la operación, la clave y el valor. Sus campos están en [`spl.md`](spl.md).

