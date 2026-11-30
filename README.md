Padiuxhi Bike · Sistema de Renta y Operación de Bicicletas

Sistema web integral para la gestión de reservas en línea, cotizaciones dinámicas, pagos simulados, control operativo en mostrador/taller y administración gerencial para Padiuxhi Bike (Oaxaca de Juárez).


---
Tecnologías utilizadas

* **Backend:** Node.js, Express, `oracledb` (Thin mode), `bcrypt`, `express-session`.
* **Base de Datos:** Oracle Database 21c XE (esquema `bici_owner`).
* **Frontend:** HTML5, CSS3, JavaScript (Fetch API) y Chart.js para reportes visuales.
---

---
Requisitos previos

1. **Node.js** 
2. **Oracle Database 21c XE** activo y accesible en local.

---

---
 Instalación y puesta en marcha

1. Configurar la Base de Datos (Oracle)
Ejecuta los scripts SQL incluidos en el proyecto en el siguiente orden dentro de SQL Developer o SQL*Plus (conectado al esquema `bici_owner`):

1. `01_ddl.sql` — Creación de tablas, restricciones, llaves e índices.
2. `02_dml_datos.sql` — Carga inicial de catálogos, sucursales, bicicletas, tarifas y usuarios.
3. `03_plsql.sql` — Funciones (`fn_calcular_costo`), procedimientos (`sp_crear_reserva`), vistas y triggers de negocio (`RN-14`).

*(Ajusta los nombres de los archivos si en tu carpeta tienen otro prefijo).*

### 2. Instalar dependencias de Node.js
Abre una terminal en la raíz del proyecto (`02_portal_web`) y ejecuta:

npm install
