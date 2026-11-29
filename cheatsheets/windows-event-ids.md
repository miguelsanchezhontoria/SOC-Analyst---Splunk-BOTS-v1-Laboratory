# Cheatsheet de Windows Event IDs

Chuleta de los identificadores de eventos nativos de Windows. Se rellena a medida que aparecen en el laboratorio.

> **Estado:** el escenario 1 (defacement web) se resolvió solo con eventos de **Sysmon**. El escenario 2 ([`writeup2-Ransomware.pdf`](../botsv1/writeups/writeup2-Ransomware.pdf)) es el primero que utiliza eventos nativos de Windows (4624, 4688, 5140 y 5145), tomados del sourcetype `WinEventLog`.

## Sysmon frente a eventos nativos de Windows

En los dos escenarios se trabajó con registros Sysmon almacenados en el origen `XmlWinEventLog`. Los códigos identificados fueron:

| ID | Evento | Esc. |
|---:|---|:---:|
| 1 | Process Creation | 1, 2 |
| 2 | File Creation Time Changed | 2 |
| 3 | Network Connection | 1, 2 |
| 5 | Process Terminated | 1 |
| 7 | Image Loaded | 1 |
| 11 | File Create (sin resultados para `osk.exe`) | 2 |

Estos identificadores pertenecen a **Sysmon**, no a los registros nativos *Security*, *System* o *Application*. **Los mismos números pueden significar cosas distintas en cada canal**, así que conviene confirmar siempre de qué fuente procede el evento antes de interpretarlo. Los detalles de Sysmon están en [`sysmon.md`](sysmon.md).

Los eventos nativos de Windows se consultan en el sourcetype `WinEventLog`, distinto de `XmlWinEventLog`.

## IDs nativos documentados

| ID | Canal | Qué significa | Por qué importa a un analista | Visto en |
|---:|---|---|---|---|
| 4624 | Security | Inicio de sesión correcto | Permite saber quién se autenticó, cuándo y desde dónde. En `we9041srv` aparecieron 42 eventos asociados a la IP del equipo infectado entre las 17:49:52 y las 19:21:19. No se analizaron individualmente | Esc. 2, `we9041srv` |
| 4688 | Security | Creación de un proceso (requiere auditoría activada) | Equivale al ID 1 de Sysmon. Sirve para corroborar un proceso con una segunda fuente independiente | Esc. 2, `we8105desk` |
| 5140 | Security | Se accedió a un recurso compartido de red | Indica que una cuenta o equipo se ha conectado a un recurso compartido. En `we9041srv`: 50 eventos, entre las 17:49:52 y las 19:27:24 | Esc. 2, `we9041srv` |
| 5145 | Security | Se comprobó el acceso a un archivo o carpeta de un recurso compartido | Es el evento que permitió medir el impacto en el recurso compartido: 16.904 eventos desde la IP del equipo infectado, entre las 17:49:52 y las 19:27:24 | Esc. 2, `we9041srv` |

### Event ID 4688: creación de proceso (nativo)

Registra la creación de un proceso a nivel de sistema operativo, independientemente de Sysmon.

**Aplicación en el escenario 2:** corroboró, junto con el Event ID 1 de Sysmon, que a las 18:15:11 `notepad.exe` abrió `# DECRYPT MY FILES #.txt` y que a las 18:15:12 `wscript.exe` ejecutó `# DECRYPT MY FILES #.vbs`. Contar con dos fuentes independientes refuerza la confianza en el hallazgo: es el criterio de "Confirmado" definido en el writeup.

### Event ID 5140 y 5145: acceso a recursos compartidos

El 5140 registra la conexión a un recurso compartido y el 5145 cada comprobación de acceso a un archivo o carpeta dentro de él. Son los eventos que registra el **servidor** que aloja el recurso, no el equipo que accede. Por eso el impacto del ransomware se vio en `we9041srv` y no en `we8105desk`.

Campos del 5145 utilizados:

| Campo | Qué contiene |
|---|---|
| `Source_Address` | IP desde la que se accede (aquí, la del equipo infectado) |
| `Account_Name` | Cuenta con la que se accede |
| `Share_Name` | Recurso compartido (por ejemplo, `\\*\fileshare`, `SYSVOL`, `IPC$`, `NETLOGON`) |
| `Relative_Target_Name` | Ruta y nombre del archivo dentro del recurso |
| `Accesses` | Permisos solicitados sobre el archivo (lectura de atributos, escritura...) |

**Aplicación en el escenario 2:**

- Se buscó la IP del equipo infectado (`192.168.250.100`) en el resto de equipos, y la actividad relevante se concentró en `we9041srv`.
- 16.865 de los 16.904 eventos 5145 correspondían a la cuenta `bob.smith` sobre `\\*\fileshare`. El resto eran recursos habituales de Windows (`SYSVOL`, `IPC$`, `NETLOGON`) y se descartaron.
- `Relative_Target_Name` permitió localizar archivos con extensión `.cerber` y archivos con el nombre `# DECRYPT MY FILES #` en cuatro formatos (HTML, TXT, URL y VBS).

**Precauciones al interpretarlos:**

- Un evento 5145 es una **comprobación de acceso**, no una prueba de que el archivo se haya cifrado. Los registros reflejan accesos y permisos, pero no el contenido escrito.
- Un mismo archivo puede generar varios eventos. Para contar archivos se usa `dc(Relative_Target_Name)` y no `count`.
- Por eso en el writeup las conclusiones se redactan como "accesos" y el cifrado de los `.cerber` se marca como **Probable**, no como demostrado.

### Event ID 4624: inicio de sesión

**Aplicación en el escenario 2:** aparecieron 42 eventos en `we9041srv` en el mismo intervalo que los accesos al recurso compartido. Se anotaron como contexto y no se analizaron en detalle.

## Referencia general (aún sin verificar en el dataset)

Equivalencias habituales entre eventos nativos y de Sysmon. Se mantienen aquí hasta comprobar si el dataset los contiene.

| ID nativo | Canal | Qué significa | Equivalente aproximado en Sysmon |
|---:|---|---|---|
| 4625 | Security | Inicio de sesión fallido | — |

## Cómo saber qué IDs existen realmente

En lugar de documentar de memoria, se consultan los IDs presentes en el dataset. Los eventos nativos están en el sourcetype `WinEventLog`, que fue el que se utilizó en el escenario 2:

```spl
index=botsv1 earliest=0 sourcetype=WinEventLog
| stats count by EventCode
| sort 0 EventCode
```

Y los de Sysmon:

```spl
index=botsv1 earliest=0 sourcetype=XmlWinEventLog
| stats count by EventCode
| sort 0 EventCode
```

Para comprobar qué orígenes hay dentro de cada sourcetype:

```spl
index=botsv1 earliest=0 sourcetype=XmlWinEventLog
| stats count by source
```

Para ver en qué equipos aparece un evento concreto y en qué horas, como se hizo con el 5145:

```spl
index=botsv1 earliest=0 sourcetype=WinEventLog EventCode=5145
| stats count min(_time) as primera max(_time) as ultima by host
| convert ctime(primera) ctime(ultima)
```
