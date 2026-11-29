## Contexto
Cada dashboard cuenta con su código en formato JSON como una imagen para poder verlo de manera más visual. Cada uno de estos archivos están en esta carpeta (en total son 6, dos por dashboard, los de este escenario son los 4, 5 y 6). Los paneles más comunes son tablas, gráficos de barras y gráficos circulares, aunque hay otros formatos también. Al incluir esta carpeta se pretende tener un apoyo más "sencillo" para poder comprender el escenario desde otro punto de vista.

## 4. Ransomware Incident Overview
Panel 1. Event Activity Over Time -> Evolución temporal de los eventos del equipo afectado.\
Panel 2. Events by Sourcetype -> Distribución de eventos entre XmlWinEventLog, WinEventLog y WinRegistry.\
Panel 3. Events by EventCode -> Distribución de los principales EventCode de Sysmon.\
Panel 4. Activity by User -> Actividad registrada por usuario en el equipo afectado.\
Panel 5. Key Events Timeline -> Tabla cronológica con los eventos más relevantes del incidente.\
Panel 6. Affected Host Activity -> Resumen de actividad del equipo we8105desk, incluyendo volumen de eventos y periodo observado.\

## 5. Infection & Execution Analysis
Panel 1. Initial Infection Artifact -> Eventos relacionados con Miranda_Tate_unveiled.dotm y su apertura.\
Panel 2. Process Execution Chain -> Cadena de procesos desde Microsoft Word hasta los procesos que ejecutan el script.\
Panel 3. Suspicious Command Lines -> Comandos ejecutados por cmd.exe, wscript.exe y otros procesos relevantes.\
Panel 4. Script Execution Activity -> Actividad asociada al script 20429.vbs y otros scripts identificados.\
Panel 5. Registry Modifications -> Cambios relevantes en el registro de Windows relacionados con el incidente.\
Panel 6. Suspicious File and Process Activity -> Archivos temporales y procesos adicionales relacionados con la ejecución.\

## 6. Communications & Ransomware Impact
Panel 1. DNS Queries -> Dominios consultados por el equipo durante el incidente.\
Panel 2. Network Connections -> Conexiones de red del equipo, agrupadas por IP y puerto de destino.\
Panel 3. HTTP Activity -> Peticiones HTTP y dominios relacionados con la actividad del ransomware.\
Panel 4. File Encryption Activity -> Actividad de creación o modificación de archivos relacionada con el cifrado y sus extensiones.\
Panel 5. Shared Resources Impact -> Actividad sobre recursos compartidos afectados por el ransomware.\
Panel 6. Ransom Note & Payment Information -> Evidencias de la nota de rescate, instrucciones de pago y cantidad solicitada.\
