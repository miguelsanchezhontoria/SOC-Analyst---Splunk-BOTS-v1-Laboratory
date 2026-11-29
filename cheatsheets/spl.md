# Cheatsheet de SPL

Chuleta de los comandos de Splunk (SPL) utilizados en el laboratorio.

> **Cómo se usa:** una búsqueda tiene una parte de filtro (antes del primer `|`) y una cadena de comandos separados por `|`, donde cada comando recibe el resultado del anterior.
>
> **Convención:** `<IP>`, `<campo>` y similares son marcadores que hay que sustituir.
>
> **Dónde se usaron:** la columna "Esc." indica el escenario en el que se utilizó cada elemento. "Esc. 1" remite a [`writeup1-Defacement_Web.pdf`](../botsv1/writeups/writeup1-Defacement_Web.pdf) y "Esc. 2" a [`writeup2-Ransomware.pdf`](../botsv1/writeups/writeup2-Ransomware.pdf).

## 1. Filtros (parte inicial de la búsqueda)

| Elemento | Qué hace | Ejemplo | Esc. |
|---|---|---|:---:|
| `index=botsv1` | Limita la búsqueda al índice del laboratorio | `index=botsv1 ...` | 1, 2 |
| `earliest=0` | Busca desde el instante 0 (1970), es decir, sin límite de fecha. Prevalece sobre el selector de tiempo de la pantalla. Necesario porque los eventos son de 2016 | `index=botsv1 earliest=0` | 1, 2 |
| `earliest="<fecha>"` / `latest="<fecha>"` | Acota la búsqueda a una ventana concreta. Formato `MM/DD/AAAA:HH:MM:SS`. Evita mezclar eventos de otras horas y reduce el volumen | `earliest="08/24/2016:17:48:00" latest="08/24/2016:17:50:00"` | 2 |
| `host="<equipo>"` | Limita por el equipo que generó el evento. Distinto de buscar el nombre como texto libre, que también devuelve eventos de otros equipos que lo mencionan | `host="we8105desk"` | 1, 2 |
| `sourcetype=<X>` | Selecciona los registros de un tipo de fuente | `sourcetype=stream:http` | 1, 2 |
| `src_ip="<IP>"` / `dest_ip="<IP>"` | Limita por IP de origen o destino | `src_ip="40.80.148.42"` | 1 |
| `uri_path="<ruta>"` | Filtra por la ruta solicitada | `uri_path="/joomla/administrator/index.php"` | 1 |
| `http_method=<M>` | Filtra por método HTTP. `POST` es el que se usa para enviar formularios y credenciales | `http_method=POST` | 1 |
| `cookie="<valor>"` | Filtra por la cookie de sesión | `cookie="<cookie>"` | 1 |
| `flow_id=<N>` | Selecciona los eventos del mismo flujo de red (Suricata) | `flow_id=<N>` | 1 |
| `EventCode=<N>` | Selecciona un tipo de evento de Windows o Sysmon. Ver [`sysmon.md`](sysmon.md) y [`windows-event-ids.md`](windows-event-ids.md) | `EventCode=1` | 1, 2 |
| `ProcessGuid="{...}"` | Identifica un proceso concreto y permite correlacionar todos sus eventos | `ProcessGuid="{<GUID>}"` | 1 |
| `ProcessId=<N>` / `ParentProcessId=<N>` | Selecciona un proceso por su PID, o los procesos hijos de un PID. Sirve para reconstruir cadenas de procesos en una ventana corta | `ParentProcessId=3968` | 2 |
| `Image="*<ruta>"` / `ParentImage` / `CommandLine` | Filtra por el ejecutable, su proceso padre o su línea de comandos. Se combina con comodines | `Image="*wscript.exe"`, `CommandLine="*121214.tmp*"` | 2 |
| `Source_Address="<IP>"` | Filtra los eventos de acceso a recursos compartidos (5145) por la IP desde la que se accede | `Source_Address="192.168.250.100"` | 2 |
| Texto libre | Busca el término en todo el evento, sin indicar campo. Las comillas buscan una cadena exacta | `imreallynotbatman.com`, `".exe"`, `"3791.exe"`, `"DECRYPT MY FILES"` | 1, 2 |
| `*` | Comodín dentro de un valor | `form_data="*install_package*"` | 1, 2 |
| `OR` y paréntesis | Combina condiciones; los paréntesis agrupan | `(src_ip="<IP1>" OR src_ip="<IP2>")` | 1, 2 |
| `NOT` | Excluye eventos que cumplen una condición | `"192.168.250.100" NOT host="we8105desk"` | 2 |

## 2. Comandos de transformación (después del `|`)

| Comando | Qué hace | Ejemplo | Esc. |
|---|---|---|:---:|
| `stats count by <campo>` | Cuenta los eventos agrupados por el valor de un campo. **Descarta los eventos que no tienen ese campo** | `stats count by src_ip` | 1, 2 |
| `stats count by <c1> <c2>` | Agrupa por la combinación de dos campos | `stats count by uri_path status` | 1, 2 |
| `min(_time)` / `max(_time)` | Dentro de `stats`, devuelven la hora del primer y del último evento de cada grupo. Sirven para acotar cuándo empieza y termina una actividad | `stats count min(_time) as primera max(_time) as ultima by host` | 2 |
| `dc(<campo>)` | Dentro de `stats`, cuenta valores **distintos** (distinct count). Distingue "48.196 eventos" de "16.384 IPs distintas" | `stats count dc(DestinationIp) as ips by Image` | 2 |
| `values(<campo>)` | Dentro de `stats`, lista los valores distintos de un campo en cada grupo | `values(DestinationPort) as puertos` | 2 |
| `convert ctime(<campo>)` | Convierte un campo de tiempo (segundos desde 1970) a fecha legible. Se usa tras `min/max(_time)` | `convert ctime(primera) ctime(ultima)` | 2 |
| `sort - count` | Ordena de mayor a menor número de eventos | `sort - count` | 1, 2 |
| `sort 0 _time` | Ordena cronológicamente **sin límite de resultados** | `sort 0 _time` | 1, 2 |
| `sort EventCode` | Ordena por código de evento de menor a mayor | `sort EventCode` | 1 |
| `head <N>` | Se queda con las N primeras filas del resultado. Se usó durante la investigación para limitar listados largos | `sort - count \| head 10` | 2 |
| `table <campos>` | Muestra solo las columnas indicadas | `table _time src_ip src_headers` | 1, 2 |
| `table _time _raw` | Muestra el evento completo sin interpretar. Útil cuando faltan campos extraídos o se quiere ver el valor exacto escrito (p. ej. en el registro) | `table _time _raw` | 2 |
| `dedup <campos>` | Conserva un solo evento por cada combinación de valores | `dedup site dest_ip` | 1 |
| `search <condición>` | Filtra el resultado intermedio. Con `!=` se excluyen valores | `search status!="303"` | 1 |
| `where <condición>` | Filtra el resultado con una expresión evaluada (comparaciones, funciones). Se usó para delimitar por hora exacta | `where _time>=strptime("2016-08-24 17:43:15","%Y-%m-%d %H:%M:%S")` | 2 |
| `strptime(<texto>,"<formato>")` | Convierte una fecha escrita en texto a tiempo de Splunk, para compararla con `_time` dentro de `where` | `strptime("2016-08-24 17:43:25","%Y-%m-%d %H:%M:%S")` | 2 |
| `eval <campo>=<expr>` | Crea o modifica un campo calculado | `eval status=coalesce(status,"SIN_STATUS")` | 1, 2 |
| `coalesce(a,b)` | Devuelve el primer valor que no sea nulo. Sirve para dar una etiqueta a eventos sin campo | `coalesce(status,"SIN_STATUS")` | 1, 2 |
| `if(<condición>, a, b)` | Condicional: devuelve `a` si se cumple y `b` si no. Se puede usar para agrupar muchos valores en una sola etiqueta | `if(tostring(DestinationPort)="6892","(barrido, varias IP)",DestinationIp)` | 1, 2 |
| `tostring(<campo>)` | Convierte un valor a texto, para compararlo con una cadena | `tostring(DestinationPort)="6892"` | 2 |
| `.` (concatenar) | Une textos dentro de un `eval` | `DestinationIp." ".coalesce(DestinationHostname,"")` | 2 |
| `case(<c1>,<r1>,<c2>,<r2>)` | Devuelve el resultado de la primera condición que se cumple. Sirve para clasificar eventos en categorías | `case(like(Relative_Target_Name,"%.cerber"),"archivo cifrado")` | 2 |
| `like(<campo>,"<patrón>")` | Compara con un patrón donde `%` es el comodín. Se usa dentro de `case` o `where` | `like(Relative_Target_Name,"%DECRYPT MY FILES%")` | 2 |
| `isnotnull(<campo>)` | Comprueba que el campo existe. Con `where` descarta los eventos que no encajaron en ninguna categoría | `where isnotnull(tipo)` | 2 |
| `rex field=<campo> "<regex>"` | Extrae un nuevo campo con una expresión regular | Ver siguiente apartado | 1, 2 |

### Extraer un parámetro de un formulario con `rex`

```spl
| rex field=form_data "(?:^|&)passwd=(?<password>[^&]+)"
```

- `field=form_data`: campo del que se extrae.
- `(?:^|&)`: el parámetro empieza al principio del texto o tras un `&`.
- `passwd=`: nombre del parámetro buscado.
- `(?<password>[^&]+)`: captura, en un campo llamado `password`, todo lo que sigue hasta el siguiente `&`.

### Otras extracciones con `rex` (escenario 2)

| Objetivo | Expresión | Qué captura |
|---|---|---|
| Dispositivo USB en el registro | `rex field=key_path "usbstor#disk&(?<dispositivo>[^#]+)"` | El texto que sigue a `usbstor#disk&` hasta el siguiente `#` (fabricante, producto y revisión) |
| SHA256 dentro de `Hashes` | `rex field=Hashes "SHA256=(?<sha256>[A-F0-9]{64})"` | Los 64 caracteres hexadecimales del SHA256, separados del resto de hashes |
| Extensión de un archivo | `rex field=Relative_Target_Name "\.(?<extension>\w+)$"` | Las letras tras el último punto, al final del nombre |

## 3. Búsquedas de administración del laboratorio

| Consulta | Qué hace |
|---|---|
| `\| rest /services/apps/local splunk_server=local \| table title label version visible disabled \| sort title` | Lista todas las apps instaladas, incluidas las que no aparecen en el menú, con su versión |
| `\| rest /services/apps/local splunk_server=local \| search disabled=0 \| table label version visible \| sort label` | Lista las apps que Splunk tiene habilitadas |
| `index=botsv1 earliest=0` | Muestra todos los eventos del índice, uno a uno |
| `index=botsv1 earliest=0 \| stats count` | Cuenta el total de eventos del índice |

## 4. Sourcetypes del laboratorio

| Sourcetype | Contenido | Esc. |
|---|---|:---:|
| `stream:http` | Tráfico HTTP capturado en red | 1, 2 |
| `suricata` | Alertas y eventos del IDS | 1, 2 |
| `iis` | Registros del servidor web IIS | 1 |
| `fortigate_utm` | Registros de seguridad del firewall | 1, 2 |
| `fortigate_traffic` | Registros de tráfico del firewall. Aparece al buscar las IPs externas del escenario 2; no se analizó | 2 |
| `XmlWinEventLog` | Eventos de Windows en XML (Sysmon, en este laboratorio) | 1, 2 |
| `WinEventLog` | Eventos nativos de Windows (4624, 4688, 5140, 5145...). Ver [`windows-event-ids.md`](windows-event-ids.md) | 2 |
| `WinRegistry` | Modificaciones del registro de Windows, con proceso, tipo de operación, clave y valor | 2 |
| `stream:dns` | Consultas DNS capturadas en red. Aparece al buscar las IPs del escenario 2; no se analizó | 2 |

### Equipos que intervienen

| Host | Función | Esc. |
|---|---|:---:|
| `we1149srv` | Servidor web (IIS/Joomla) comprometido | 1 |
| `we8105desk` | Estación de Bob Smith, infectada por ransomware. IP 192.168.250.100 | 2 |
| `we9041srv` | Servidor con el recurso compartido `\\*\fileshare` afectado | 2 |

### Campos de `WinRegistry`

| Campo | Qué contiene |
|---|---|
| `process_image` | Proceso que realiza el cambio |
| `pid` | Identificador de ese proceso |
| `registry_type` | Operación: `CreateKey`, `SetValue`, `DeleteKey`... |
| `key_path` | Clave afectada |
| `data_type` / `data` | Tipo y valor escrito (p. ej. la ruta del ejecutable que se lanzará al iniciar sesión) |
| `event_status` | Resultado de la operación |


