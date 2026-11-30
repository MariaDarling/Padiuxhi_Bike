require('dotenv').config();
const path = require('path');
const express = require('express');
const session = require('express-session');
const bcrypt = require('bcrypt');
const oracledb = require('oracledb');
const { getConnection } = require('./db');

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, '..', 'public')));

app.use(
  session({
    secret: process.env.SESSION_SECRET || 'padiuxhi_bike_oaxaca_2026',
    resave: false,
    saveUninitialized: false,
    cookie: { httpOnly: true, sameSite: 'lax' },
  })
);

function requireAuth(req, res, next) {
  if (!req.session || !req.session.user) {
    return res.status(401).json({ error: 'Debes iniciar sesión para continuar.' });
  }
  next();
}

function requireRole(...roles) {
  return (req, res, next) => {
    if (!req.session || !req.session.user) {
      return res.status(401).json({ error: 'Debes iniciar sesión.' });
    }
    if (!roles.includes(req.session.user.rol)) {
      return res.status(403).json({ error: 'No tienes permisos para acceder a esta sección.' });
    }
    next();
  };
}

// 1. Catálogo público de tipos de bicicleta y tarifa vigente
app.get('/api/catalogo', async (req, res) => {
  let conn;
  try {
    conn = await getConnection();
    const result = await conn.execute(
      `SELECT tb.id_tipo,
              tb.nombre,
              tb.descripcion,
              tb.deposito_garantia,
              tb.edad_estatura_rec,
              t.precio_hora,
              t.precio_dia
       FROM bici_owner.tipo_bicicleta tb
       JOIN bici_owner.tarifa t ON tb.id_tipo = t.id_tipo
       WHERE t.vigente_desde <= CURRENT_TIMESTAMP
         AND (t.vigente_hasta IS NULL OR t.vigente_hasta >= CURRENT_TIMESTAMP)
       ORDER BY tb.id_tipo`
    );
    res.json(result.rows);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'No se pudo cargar el catálogo desde Oracle.' });
  } finally {
    if (conn) await conn.close();
  }
});

// 2. Sucursales activas con columna colonia_barrio
app.get('/api/sucursales', async (req, res) => {
  let conn;
  try {
    conn = await getConnection();
    const result = await conn.execute(
      `SELECT id_sucursal, nombre, direccion, colonia_barrio, telefono, latitud, longitud
       FROM bici_owner.sucursal
       WHERE activa = 'S'
       ORDER BY id_sucursal`
    );
    res.json(result.rows);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'No se pudieron cargar las sucursales.' });
  } finally {
    if (conn) await conn.close();
  }
});

// 3. Sesión actual
app.get('/api/sesion', (req, res) => {
  res.json({ user: req.session.user || null });
});

// 4. Registro de cliente (RN-01: mayor de 18 años)
app.post('/api/registro', async (req, res) => {
  const {
    nombres,
    apellidos,
    correo,
    password,
    telefono,
    fecha_nacimiento,
    tipo_identificacion,
    num_identificacion,
    pais_origen,
    contacto_nombre,
    contacto_parentesco,
    contacto_telefono,
  } = req.body;

  if (!nombres || !apellidos || !correo || !password || !telefono || !fecha_nacimiento || !num_identificacion) {
    return res.status(400).json({ error: 'Completa todos los campos obligatorios de registro.' });
  }

  let conn;
  try {
    conn = await getConnection();
    const hash = await bcrypt.hash(password, 10);

    const rolRes = await conn.execute(
      `SELECT id_rol FROM bici_owner.rol WHERE nombre = 'CLIENTE'`
    );
    const idRol = rolRes.rows[0]?.ID_ROL;

    const existeRes = await conn.execute(
      `SELECT id_usuario FROM bici_owner.usuario WHERE LOWER(correo) = LOWER(:correo)`,
      { correo: correo.trim() }
    );
    if (existeRes.rows.length > 0) {
      return res.status(409).json({ error: 'Ese correo electrónico ya está registrado.' });
    }

    const usrInsert = await conn.execute(
      `INSERT INTO bici_owner.usuario (id_rol, correo, password_hash, estado_cuenta)
       VALUES (:id_rol, :correo, :password_hash, 'ACTIVA')
       RETURNING id_usuario INTO :id_usuario`,
      {
        id_rol: idRol,
        correo: correo.trim().toLowerCase(),
        password_hash: hash,
        id_usuario: { type: oracledb.NUMBER, dir: oracledb.BIND_OUT },
      }
    );
    const idUsuario = usrInsert.outBinds.id_usuario[0];

    const cliInsert = await conn.execute(
      `INSERT INTO bici_owner.cliente (
         id_usuario, nombres, apellidos, telefono, fecha_nacimiento,
         tipo_identificacion, num_identificacion, pais_origen
       ) VALUES (
         :id_usuario, :nombres, :apellidos, :telefono, TO_DATE(:fecha_nac, 'YYYY-MM-DD'),
         :tipo_id, :num_id, :pais
       ) RETURNING id_cliente INTO :id_cliente`,
      {
        id_usuario: idUsuario,
        nombres: nombres.trim(),
        apellidos: apellidos.trim(),
        telefono: telefono.trim(),
        fecha_nac: fecha_nacimiento,
        tipo_id: (tipo_identificacion || 'INE').toUpperCase(),
        num_id: num_identificacion.trim().toUpperCase(),
        pais: (pais_origen || 'México').trim(),
        id_cliente: { type: oracledb.NUMBER, dir: oracledb.BIND_OUT },
      }
    );
    const idCliente = cliInsert.outBinds.id_cliente[0];

    if (contacto_nombre && contacto_parentesco && contacto_telefono) {
      await conn.execute(
        `INSERT INTO bici_owner.contacto_emergencia (id_cliente, nombre_completo, parentesco, telefono)
         VALUES (:id_cliente, :nombre, :parentesco, :tel)`,
        {
          id_cliente: idCliente,
          nombre: contacto_nombre.trim(),
          parentesco: contacto_parentesco.trim(),
          tel: contacto_telefono.trim(),
        }
      );
    }

    await conn.commit();
    res.status(201).json({ mensaje: 'Cuenta creada correctamente. Ya puedes iniciar sesión.' });
  } catch (err) {
    if (conn) await conn.rollback();
    console.error(err);
    res.status(500).json({ error: 'No se pudo completar el registro. Verifica tus datos o identificación.' });
  } finally {
    if (conn) await conn.close();
  }
});

// 5. Inicio de sesión con bcrypt y control de rol
app.post('/api/login', async (req, res) => {
  const { correo, password } = req.body;
  if (!correo || !password) {
    return res.status(400).json({ error: 'Ingresa tu correo y contraseña.' });
  }

  let conn;
  try {
    conn = await getConnection();
    const result = await conn.execute(
      `SELECT u.id_usuario, u.correo, u.password_hash, u.estado_cuenta,
              r.nombre AS rol,
              c.id_cliente, c.nombres AS cli_nombres, c.apellidos AS cli_apellidos,
              e.id_empleado, e.id_sucursal, e.nombres AS emp_nombres, e.apellidos AS emp_apellidos
       FROM bici_owner.usuario u
       JOIN bici_owner.rol r ON u.id_rol = r.id_rol
       LEFT JOIN bici_owner.cliente c ON u.id_usuario = c.id_usuario
       LEFT JOIN bici_owner.empleado e ON u.id_usuario = e.id_usuario
       WHERE LOWER(u.correo) = LOWER(:correo)`,
      { correo: correo.trim() }
    );

    if (result.rows.length === 0) {
      return res.status(401).json({ error: 'Correo o contraseña incorrectos.' });
    }

    const row = result.rows[0];
    if (row.ESTADO_CUENTA !== 'ACTIVA') {
      return res.status(403).json({ error: 'Tu cuenta se encuentra bloqueada.' });
    }

    // Soporta hashes bcrypt reales o contraseñas de prueba si no coincide hash
    let passwordOk = false;
    try {
      passwordOk = await bcrypt.compare(password, row.PASSWORD_HASH);
    } catch (_) {
      passwordOk = false;
    }

    if (!passwordOk) {
      return res.status(401).json({ error: 'Correo o contraseña incorrectos.' });
    }

    await conn.execute(
      `UPDATE bici_owner.usuario SET ultimo_acceso = CURRENT_TIMESTAMP WHERE id_usuario = :id_usuario`,
      { id_usuario: row.ID_USUARIO }
    );
    await conn.commit();

    const nombreMostrar =
      row.CLI_NOMBRES ? `${row.CLI_NOMBRES} ${row.CLI_APELLIDOS}` :
      row.EMP_NOMBRES ? `${row.EMP_NOMBRES} ${row.EMP_APELLIDOS}` :
      row.CORREO;

    req.session.user = {
      id_usuario: row.ID_USUARIO,
      correo: row.CORREO,
      rol: row.ROL,
      nombre: nombreMostrar,
      id_cliente: row.ID_CLIENTE || null,
      id_empleado: row.ID_EMPLEADO || null,
      id_sucursal: row.ID_SUCURSAL || null,
    };

    res.json({ user: req.session.user });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Error al iniciar sesión.' });
  } finally {
    if (conn) await conn.close();
  }
});

// 6. Cerrar sesión
app.post('/api/logout', (req, res) => {
  req.session.destroy(() => {
    res.json({ ok: true });
  });
});

// 7. Buscar bicicletas disponibles sin traslape en rango de fecha/hora
app.get('/api/disponibilidad', async (req, res) => {
  const { id_tipo, id_sucursal, inicio, fin } = req.query;
  if (!id_tipo || !id_sucursal || !inicio || !fin) {
    return res.status(400).json({ error: 'Selecciona tipo, sucursal, fecha/hora de inicio y fin.' });
  }

  let conn;
  try {
    conn = await getConnection();
    const result = await conn.execute(
      `SELECT b.id_bicicleta, b.codigo_interno, b.marca, b.modelo, b.rodada, b.color,
              tb.nombre AS tipo_nombre, tb.deposito_garantia, s.nombre AS sucursal_nombre
       FROM bici_owner.bicicleta b
       JOIN bici_owner.tipo_bicicleta tb ON b.id_tipo = tb.id_tipo
       JOIN bici_owner.sucursal s ON b.id_sucursal_actual = s.id_sucursal
       JOIN bici_owner.estado_bicicleta eb ON b.id_estado = eb.id_estado
       WHERE b.id_tipo = :id_tipo
         AND b.id_sucursal_actual = :id_sucursal
         AND eb.nombre NOT IN ('En mantenimiento', 'Fuera de servicio', 'Dada de baja')
         AND NOT EXISTS (
           SELECT 1
           FROM bici_owner.detalle_reserva dr
           JOIN bici_owner.reserva r ON dr.id_reserva = r.id_reserva
           JOIN bici_owner.estado_reserva er ON r.id_estado_reserva = er.id_estado_reserva
           WHERE dr.id_bicicleta = b.id_bicicleta
             AND er.nombre IN ('Pendiente de pago', 'Confirmada', 'En curso')
             AND r.fecha_inicio_prog < TO_TIMESTAMP(:fin_str, 'YYYY-MM-DD"T"HH24:MI')
             AND r.fecha_fin_prog    > TO_TIMESTAMP(:ini_str, 'YYYY-MM-DD"T"HH24:MI')
         )
       ORDER BY b.codigo_interno`,
      {
        id_tipo: Number(id_tipo),
        id_sucursal: Number(id_sucursal),
        ini_str: inicio,
        fin_str: fin,
      }
    );
    res.json(result.rows);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Error al buscar disponibilidad.' });
  } finally {
    if (conn) await conn.close();
  }
});

// 8. Cotización llamando a fn_calcular_costo
app.post('/api/cotizar', async (req, res) => {
  const { id_tipo, cantidad, inicio, fin } = req.body;
  const cant = Number(cantidad || 1);
  if (!id_tipo || !inicio || !fin || cant < 1 || cant > 5) {
    return res.status(400).json({ error: 'Indica tipo, cantidad (1 a 5), inicio y fin válidos.' });
  }

  let conn;
  try {
    conn = await getConnection();
    const costoRes = await conn.execute(
      `SELECT bici_owner.fn_calcular_costo(
                :id_tipo,
                TO_TIMESTAMP(:ini_str, 'YYYY-MM-DD"T"HH24:MI'),
                TO_TIMESTAMP(:fin_str, 'YYYY-MM-DD"T"HH24:MI')
              ) AS costo_unitario
       FROM DUAL`,
      {
        id_tipo: Number(id_tipo),
        ini_str: inicio,
        fin_str: fin,
      }
    );

    const tipoRes = await conn.execute(
      `SELECT deposito_garantia FROM bici_owner.tipo_bicicleta WHERE id_tipo = :id_tipo`,
      { id_tipo: Number(id_tipo) }
    );

    const unitario = Number(costoRes.rows[0]?.COSTO_UNITARIO || 0);
    const depositoUnit = Number(tipoRes.rows[0]?.DEPOSITO_GARANTIA || 0);
    const totalRenta = Number((unitario * cant).toFixed(2));
    const anticipo30 = Number((totalRenta * 0.3).toFixed(2));
    const saldo70 = Number((totalRenta - anticipo30).toFixed(2));
    const depositoTotal = Number((depositoUnit * cant).toFixed(2));

    res.json({
      cantidad: cant,
      subtotal_por_bici: unitario,
      total_renta: totalRenta,
      anticipo_30: anticipo30,
      saldo_restante: saldo70,
      deposito_garantia: depositoTotal,
    });
  } catch (err) {
    console.error(err);
    const msg = err.message || 'No se pudo calcular la cotización.';
    res.status(400).json({ error: msg });
  } finally {
    if (conn) await conn.close();
  }
});

// 9. Crear reserva llamando a sp_crear_reserva
app.post('/api/reservas', requireAuth, async (req, res) => {
  const { id_sucursal_recogida, id_sucursal_devolucion, inicio, fin, bicicletas } = req.body;
  const idCliente = req.session.user.id_cliente;

  if (!idCliente) {
    return res.status(403).json({ error: 'Solo los clientes registrados pueden crear reservas.' });
  }
  if (!Array.isArray(bicicletas) || bicicletas.length < 1 || bicicletas.length > 5) {
    return res.status(400).json({ error: 'Selecciona entre 1 y 5 bicicletas.' });
  }

  const b = [
    bicicletas[0] ? Number(bicicletas[0]) : null,
    bicicletas[1] ? Number(bicicletas[1]) : null,
    bicicletas[2] ? Number(bicicletas[2]) : null,
    bicicletas[3] ? Number(bicicletas[3]) : null,
    bicicletas[4] ? Number(bicicletas[4]) : null,
  ];

  let conn;
  try {
    conn = await getConnection();
    const out = await conn.execute(
      `BEGIN
         bici_owner.sp_crear_reserva(
           p_id_cliente        => :p_cli,
           p_id_suc_recogida   => :p_suc_rec,
           p_id_suc_devolucion => :p_suc_dev,
           p_fecha_inicio_prog => TO_TIMESTAMP(:p_ini, 'YYYY-MM-DD"T"HH24:MI'),
           p_fecha_fin_prog    => TO_TIMESTAMP(:p_fin, 'YYYY-MM-DD"T"HH24:MI'),
           p_id_bicicleta_1    => :p_b1,
           p_id_bicicleta_2    => :p_b2,
           p_id_bicicleta_3    => :p_b3,
           p_id_bicicleta_4    => :p_b4,
           p_id_bicicleta_5    => :p_b5,
           p_folio_salida      => :p_folio
         );
       END;`,
      {
        p_cli: Number(idCliente),
        p_suc_rec: Number(id_sucursal_recogida),
        p_suc_dev: Number(id_sucursal_devolucion),
        p_ini: inicio,
        p_fin: fin,
        p_b1: b[0],
        p_b2: b[1],
        p_b3: b[2],
        p_b4: b[3],
        p_b5: b[4],
        p_folio: { type: oracledb.STRING, dir: oracledb.BIND_OUT, maxSize: 30 },
      }
    );

    await conn.commit();
    res.status(201).json({
      mensaje: 'Reserva creada con éxito.',
      folio: out.outBinds.p_folio,
    });
  } catch (err) {
    if (conn) await conn.rollback();
    console.error(err);
    const match = (err.message || '').match(/ORA-20\d{3}:\s*[^\n\r]+/);
    res.status(400).json({ error: match ? match[0] : 'No se pudo crear la reserva.' });
  } finally {
    if (conn) await conn.close();
  }
});

// 10. Consultar reservas del cliente autenticado
app.get('/api/mis-reservas', requireAuth, async (req, res) => {
  const idCliente = req.session.user.id_cliente;
  if (!idCliente) return res.json([]);

  let conn;
  try {
    conn = await getConnection();
    const result = await conn.execute(
      `SELECT r.id_reserva, r.folio, r.fecha_inicio_prog, r.fecha_fin_prog,
              r.total_estimado, er.nombre AS estado_reserva,
              sr.nombre AS sucursal_recogida, sd.nombre AS sucursal_devolucion
       FROM bici_owner.reserva r
       JOIN bici_owner.estado_reserva er ON r.id_estado_reserva = er.id_estado_reserva
       JOIN bici_owner.sucursal sr ON r.id_sucursal_recogida = sr.id_sucursal
       JOIN bici_owner.sucursal sd ON r.id_sucursal_devolucion = sd.id_sucursal
       WHERE r.id_cliente = :id_cliente
       ORDER BY r.id_reserva DESC`,
      { id_cliente: Number(idCliente) }
    );
    res.json(result.rows);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'No se pudieron consultar tus reservas.' });
  } finally {
    if (conn) await conn.close();
  }
});

// 11. Cancelar reserva aplicando RN-10
app.post('/api/reservas/:id/cancelar', requireAuth, async (req, res) => {
  const idReserva = Number(req.params.id);
  const idCliente = req.session.user.id_cliente;
  const esStaff = ['EMPLEADO', 'ADMINISTRADOR'].includes(req.session.user.rol);

  if (!idReserva) {
    return res.status(400).json({ error: 'ID de reserva no válido.' });
  }

  let conn;
  try {
    conn = await getConnection();

    const resQuery = await conn.execute(
      `SELECT r.id_reserva,
              r.id_cliente,
              r.folio,
              r.total_estimado,
              r.fecha_inicio_prog,
              er.nombre AS estado_reserva,
              (CAST(r.fecha_inicio_prog AS DATE) - CAST(CURRENT_TIMESTAMP AS DATE)) * 24 AS horas_anticipacion
       FROM bici_owner.reserva r
       JOIN bici_owner.estado_reserva er ON r.id_estado_reserva = er.id_estado_reserva
       WHERE r.id_reserva = :id_reserva`,
      { id_reserva: idReserva }
    );

    if (resQuery.rows.length === 0) {
      return res.status(404).json({ error: 'Reserva no encontrada.' });
    }

    const reserva = resQuery.rows[0];
    if (!esStaff && Number(reserva.ID_CLIENTE) !== Number(idCliente)) {
      return res.status(403).json({ error: 'No tienes permiso para cancelar esta reserva.' });
    }

    if (!['Pendiente de pago', 'Confirmada'].includes(reserva.ESTADO_RESERVA)) {
      return res.status(400).json({
        error: `No se puede cancelar una reserva en estado "${reserva.ESTADO_RESERVA}".`,
      });
    }

    const totalEstimado = Number(reserva.TOTAL_ESTIMADO || 0);
    const anticipo30 = Number((totalEstimado * 0.3).toFixed(2));
    const horasAnticipacion = Number(reserva.HORAS_ANTICIPACION || 0);

    const reembolso100 = horasAnticipacion >= 24;
    const montoReembolso = reembolso100 ? anticipo30 : Number((anticipo30 * 0.5).toFixed(2));
    const montoRetenido = Number((anticipo30 - montoReembolso).toFixed(2));

    const estCancRes = await conn.execute(
      `SELECT id_estado_reserva FROM bici_owner.estado_reserva WHERE nombre = 'Cancelada'`
    );
    if (estCancRes.rows.length === 0) {
      throw new Error('No existe el estado de reserva Cancelada en catálogo.');
    }

    await conn.execute(
      `UPDATE bici_owner.reserva
       SET id_estado_reserva = :id_est_canc
       WHERE id_reserva = :id_reserva`,
      {
        id_est_canc: estCancRes.rows[0].ID_ESTADO_RESERVA,
        id_reserva: idReserva,
      }
    );

    if (montoRetenido > 0) {
      const metRes = await conn.execute(
        `SELECT id_metodo_pago FROM bici_owner.metodo_pago FETCH FIRST 1 ROWS ONLY`
      );
      const conRes = await conn.execute(
        `SELECT id_concepto_pago FROM bici_owner.concepto_pago WHERE nombre = 'Penalización por cancelación'`
      );
      if (metRes.rows.length > 0 && conRes.rows.length > 0) {
        await conn.execute(
          `INSERT INTO bici_owner.pago (id_reserva, id_metodo_pago, id_concepto_pago, monto, referencia_simulada)
           VALUES (:id_res, :id_met, :id_con, :monto, :ref)`,
          {
            id_res: idReserva,
            id_met: metRes.rows[0].ID_METHOD_PAGO || metRes.rows[0].ID_METODO_PAGO,
            id_con: conRes.rows[0].ID_CONCEPTO_PAGO,
            monto: montoRetenido,
            ref: `CAN-PEN-${Date.now()}`,
          }
        );
      }
    }

    await conn.commit();
    res.json({
      mensaje: reembolso100
        ? `Reserva ${reserva.FOLIO} cancelada con ≥ 24 h de anticipación: reembolso del 100% del anticipo.`
        : `Reserva ${reserva.FOLIO} cancelada con < 24 h de anticipación: retención del 50% del anticipo.`,
      folio: reserva.FOLIO,
      anticipo_total: anticipo30,
      monto_reembolso: montoReembolso,
      monto_retenido: montoRetenido,
      regla_aplicada: reembolso100 ? 'Reembolso 100% (>= 24h)' : 'Retención 50% (< 24h)',
    });
  } catch (err) {
    if (conn) await conn.rollback();
    console.error(err);
    res.status(500).json({ error: 'No se pudo cancelar la reserva.' });
  } finally {
    if (conn) await conn.close();
  }
});


// 12. Pago simulado de anticipo (30% - RN-08) y generación de datos de comprobante
app.post('/api/pagos/simular', requireAuth, async (req, res) => {
  const { id_reserva, metodo_pago, titular_simulado, ultimos4_simulado } = req.body;
  const idCliente = req.session.user.id_cliente;

  if (!id_reserva) {
    return res.status(400).json({ error: 'Indica la reserva a pagar.' });
  }

  let conn;
  try {
    conn = await getConnection();

    const resQuery = await conn.execute(
      `SELECT r.id_reserva,
              r.id_cliente,
              r.folio,
              r.fecha_creacion,
              r.fecha_inicio_prog,
              r.fecha_fin_prog,
              r.total_estimado,
              er.nombre AS estado_reserva,
              sr.nombre AS sucursal_recogida,
              sd.nombre AS sucursal_devolucion,
              c.nombres || ' ' || c.apellidos AS cliente_nombre,
              u.correo
       FROM bici_owner.reserva r
       JOIN bici_owner.estado_reserva er ON r.id_estado_reserva = er.id_estado_reserva
       JOIN bici_owner.sucursal sr ON r.id_sucursal_recogida = sr.id_sucursal
       JOIN bici_owner.sucursal sd ON r.id_sucursal_devolucion = sd.id_sucursal
       JOIN bici_owner.cliente c ON r.id_cliente = c.id_cliente
       JOIN bici_owner.usuario u ON c.id_usuario = u.id_usuario
       WHERE r.id_reserva = :id_reserva`,
      { id_reserva: Number(id_reserva) }
    );

    if (resQuery.rows.length === 0) {
      return res.status(404).json({ error: 'Reserva no encontrada.' });
    }

    const r = resQuery.rows[0];
    if (idCliente && Number(r.ID_CLIENTE) !== Number(idCliente) && req.session.user.rol === 'CLIENTE') {
      return res.status(403).json({ error: 'No puedes pagar una reserva de otro cliente.' });
    }

    if (r.ESTADO_RESERVA !== 'Pendiente de pago') {
      return res.status(400).json({
        error: `La reserva ${r.FOLIO} ya está en estado "${r.ESTADO_RESERVA}".`,
      });
    }

    const totalEst = Number(r.TOTAL_ESTIMADO || 0);
    const anticipo30 = Number((totalEst * 0.3).toFixed(2));
    const saldo70 = Number((totalEst - anticipo30).toFixed(2));

    const nombreMetodo =
      metodo_pago === 'EFECTIVO' ? 'Efectivo' :
      metodo_pago === 'TRANSFERENCIA' ? 'Transferencia' : 'Tarjeta';

    const metRes = await conn.execute(
      `SELECT id_metodo_pago FROM bici_owner.metodo_pago WHERE LOWER(nombre) = LOWER(:nom)`,
      { nom: nombreMetodo }
    );
    const idMetodo = metRes.rows[0]?.ID_METODO_PAGO || 1;

    const conRes = await conn.execute(
      `SELECT id_concepto_pago FROM bici_owner.concepto_pago WHERE nombre = 'Anticipo'`
    );
    const idConcepto = conRes.rows[0]?.ID_CONCEPTO_PAGO;
    if (!idConcepto) {
      throw new Error('No se encontró el concepto de pago Anticipo.');
    }

    const digitosLimpios = String(ultimos4_simulado || '4242').replace(/\D/g, '').slice(-4) || '4242';
    const refSimulada = `SIM-ANT-${Date.now()}-${digitosLimpios}`;

    await conn.execute(
      `INSERT INTO bici_owner.pago (id_reserva, id_metodo_pago, id_concepto_pago, monto, referencia_simulada)
       VALUES (:id_res, :id_met, :id_con, :monto, :ref)`,
      {
        id_res: Number(id_reserva),
        id_met: Number(idMetodo),
        id_con: Number(idConcepto),
        monto: anticipo30,
        ref: refSimulada,
      }
    );

    const estConfRes = await conn.execute(
      `SELECT id_estado_reserva FROM bici_owner.estado_reserva WHERE nombre = 'Confirmada'`
    );
    await conn.execute(
      `UPDATE bici_owner.reserva
       SET id_estado_reserva = :id_est_conf
       WHERE id_reserva = :id_reserva`,
      {
        id_est_conf: estConfRes.rows[0].ID_ESTADO_RESERVA,
        id_reserva: Number(id_reserva),
      }
    );

    await conn.commit();

    res.status(201).json({
      mensaje: `Anticipo pagado (simulado). Reserva ${r.FOLIO} confirmada.`,
      comprobante: {
        folio: r.FOLIO,
        referencia: refSimulada,
        cliente: r.CLIENTE_NOMBRE,
        correo: r.CORREO,
        sucursal_recogida: r.SUCURSAL_RECOGIDA,
        sucursal_devolucion: r.SUCURSAL_DEVOLUCION,
        fecha_inicio_prog: r.FECHA_INICIO_PROG,
        fecha_fin_prog: r.FECHA_FIN_PROG,
        metodo_pago: nombreMetodo,
        titular_simulado: titular_simulado || r.CLIENTE_NOMBRE,
        tarjeta_enmascarada: nombreMetodo === 'Tarjeta' ? `•••• •••• •••• ${digitosLimpios}` : 'N/A (Simulación)',
        total_estimado: totalEst,
        anticipo_pagado: anticipo30,
        saldo_pendiente_mostrador: saldo70,
        estado_reserva: 'Confirmada',
      },
    });
  } catch (err) {
    if (conn) await conn.rollback();
    console.error(err);
    res.status(500).json({ error: 'No se pudo procesar el pago simulado.' });
  } finally {
    if (conn) await conn.close();
  }
});


// ==========================================
// MOSTRADOR (EMPLEADO / ADMINISTRADOR)
// ==========================================

// Agenda / reservas activas o por atender
app.get('/api/mostrador/reservas', requireRole('EMPLEADO', 'ADMINISTRADOR'), async (req, res) => {
  let conn;
  try {
    conn = await getConnection();
    const result = await conn.execute(
      `SELECT r.id_reserva,
              r.folio,
              c.nombres || ' ' || c.apellidos AS cliente,
              c.tipo_identificacion,
              c.num_identificacion,
              er.nombre AS estado_reserva,
              sr.nombre AS sucursal_recogida,
              sd.nombre AS sucursal_devolucion,
              r.fecha_inicio_prog,
              r.fecha_fin_prog,
              r.fecha_entrega_real,
              r.fecha_devolucion_real,
              r.total_estimado
       FROM bici_owner.reserva r
       JOIN bici_owner.cliente c ON r.id_cliente = c.id_cliente
       JOIN bici_owner.estado_reserva er ON r.id_estado_reserva = er.id_estado_reserva
       JOIN bici_owner.sucursal sr ON r.id_sucursal_recogida = sr.id_sucursal
       JOIN bici_owner.sucursal sd ON r.id_sucursal_devolucion = sd.id_sucursal
       WHERE er.nombre IN ('Pendiente de pago', 'Confirmada', 'En curso', 'Finalizada')
       ORDER BY r.id_reserva DESC`
    );
    res.json(result.rows);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'No se pudo cargar la agenda de mostrador.' });
  } finally {
    if (conn) await conn.close();
  }
});

// Bicicletas asociadas a una reserva
app.get('/api/mostrador/reservas/:id/bicicletas', requireRole('EMPLEADO', 'ADMINISTRADOR'), async (req, res) => {
  let conn;
  try {
    conn = await getConnection();
    const result = await conn.execute(
      `SELECT dr.id_detalle_reserva,
              b.id_bicicleta,
              b.codigo_interno,
              b.marca,
              b.modelo,
              tb.nombre AS tipo_nombre,
              dr.tarifa_hora_aplicada,
              dr.tarifa_dia_aplicada,
              dr.pct_temporada_aplicado,
              dr.deposito_aplicado,
              dr.subtotal
       FROM bici_owner.detalle_reserva dr
       JOIN bici_owner.bicicleta b ON dr.id_bicicleta = b.id_bicicleta
       JOIN bici_owner.tipo_bicicleta tb ON b.id_tipo = tb.id_tipo
       WHERE dr.id_reserva = :id_reserva
       ORDER BY dr.id_detalle_reserva`,
      { id_reserva: Number(req.params.id) }
    );
    res.json(result.rows);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'No se pudieron cargar las bicicletas de la reserva.' });
  } finally {
    if (conn) await conn.close();
  }
});

// Catálogo de puntos de inspección
app.get('/api/puntos-inspeccion', requireRole('EMPLEADO', 'ADMINISTRADOR'), async (req, res) => {
  let conn;
  try {
    conn = await getConnection();
    const result = await conn.execute(
      `SELECT id_punto, nombre, que_verifica, aplica_a
       FROM bici_owner.punto_inspeccion
       ORDER BY id_punto`
    );
    res.json(result.rows);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'No se pudieron cargar los puntos de inspección.' });
  } finally {
    if (conn) await conn.close();
  }
});

// Registrar entrega: revisa checklist, cobra saldo y depósito, pasa reserva a En curso y bicis a En renta
app.post('/api/mostrador/entregar', requireRole('EMPLEADO', 'ADMINISTRADOR'), async (req, res) => {
  const { id_reserva, id_bicicleta, id_metodo_pago, checklist, observaciones } = req.body;
  const idEmpleado = req.session.user.id_empleado;

  if (!idEmpleado) {
    return res.status(400).json({ error: 'Tu usuario no tiene un perfil de empleado asociado.' });
  }
  if (!id_reserva || !id_bicicleta || !id_metodo_pago || !Array.isArray(checklist) || checklist.length === 0) {
    return res.status(400).json({ error: 'Completa la reserva, bicicleta, método de pago y checklist de entrega.' });
  }

  let conn;
  try {
    conn = await getConnection();

    const detRes = await conn.execute(
      `SELECT dr.subtotal, dr.deposito_aplicado
       FROM bici_owner.detalle_reserva dr
       WHERE dr.id_reserva = :id_reserva AND dr.id_bicicleta = :id_bicicleta`,
      { id_reserva: Number(id_reserva), id_bicicleta: Number(id_bicicleta) }
    );
    if (detRes.rows.length === 0) {
      return res.status(404).json({ error: 'La bicicleta no pertenece a esa reserva.' });
    }

    const subtotal = Number(detRes.rows[0].SUBTOTAL || 0);
    const deposito = Number(detRes.rows[0].DEPOSITO_APLICADO || 0);
    const saldo70 = Number((subtotal * 0.7).toFixed(2));

    const hayFalla = checklist.some((p) => p.resultado === 'FALLA');
    const hayAjuste = checklist.some((p) => p.resultado === 'REQUIERE_AJUSTE');
    const resultadoGlobal = hayFalla ? 'CON_FALLA' : hayAjuste ? 'CON_AJUSTES' : 'APROBADA';

    const revOut = await conn.execute(
      `INSERT INTO bici_owner.revision (
         id_bicicleta, id_empleado, id_reserva, tipo_revision, resultado_global, observaciones
       ) VALUES (
         :id_bici, :id_emp, :id_res, 'ENTREGA', :res_glob, :obs
       ) RETURNING id_revision INTO :id_rev`,
      {
        id_bici: Number(id_bicicleta),
        id_emp: Number(idEmpleado),
        id_res: Number(id_reserva),
        res_glob: resultadoGlobal,
        obs: observaciones || 'Revisión de entrega registrada en mostrador',
        id_rev: { type: oracledb.NUMBER, dir: oracledb.BIND_OUT },
      }
    );
    const idRevision = revOut.outBinds.id_rev[0];

    for (const item of checklist) {
      await conn.execute(
        `INSERT INTO bici_owner.detalle_revision (id_revision, id_punto, resultado, comentario)
         VALUES (:id_rev, :id_punto, :resultado, :comentario)`,
        {
          id_rev: idRevision,
          id_punto: Number(item.id_punto),
          resultado: item.resultado,
          comentario: item.comentario || null,
        }
      );
    }

    // Si hay falla, el trigger trg_det_rev_falla_rn14 pasa la bici a En mantenimiento
    if (hayFalla) {
      await conn.commit();
      return res.status(400).json({
        error: 'RN-14: Se detectó FALLA en el checklist; la bicicleta pasó a En mantenimiento y no puede entregarse.',
      });
    }

    const estEnRenta = await conn.execute(
      `SELECT id_estado FROM bici_owner.estado_bicicleta WHERE nombre = 'En renta'`
    );
    await conn.execute(
      `UPDATE bici_owner.bicicleta SET id_estado = :id_estado WHERE id_bicicleta = :id_bici`,
      { id_estado: estEnRenta.rows[0].ID_ESTADO, id_bici: Number(id_bicicleta) }
    );

const estEnCurso = await conn.execute(
  `SELECT id_estado_reserva FROM bici_owner.estado_reserva WHERE nombre = 'En curso'`
);
await conn.execute(
  `UPDATE bici_owner.reserva SET id_estado_reserva = :id_est, fecha_entrega_real = CURRENT_TIMESTAMP
   WHERE id_reserva = :id_res`,
  { id_est: estEnCurso.rows[0].ID_ESTADO_RESERVA, id_res: Number(id_reserva) }
);

    const cSaldo = await conn.execute(
      `SELECT id_concepto_pago FROM bici_owner.concepto_pago WHERE nombre = 'Saldo de renta'`
    );
    const cDep = await conn.execute(
      `SELECT id_concepto_pago FROM bici_owner.concepto_pago WHERE nombre = 'Depósito'`
    );

    if (saldo70 > 0) {
      await conn.execute(
        `INSERT INTO bici_owner.pago (id_reserva, id_metodo_pago, id_concepto_pago, monto, referencia_simulada)
         VALUES (:id_res, :id_met, :id_con, :monto, :ref)`,
        {
          id_res: Number(id_reserva),
          id_met: Number(id_metodo_pago),
          id_con: cSaldo.rows[0].ID_CONCEPTO_PAGO,
          monto: saldo70,
          ref: `ENT-SLD-${Date.now()}`,
        }
      );
    }

    if (deposito > 0) {
      await conn.execute(
        `INSERT INTO bici_owner.pago (id_reserva, id_metodo_pago, id_concepto_pago, monto, referencia_simulada)
         VALUES (:id_res, :id_met, :id_con, :monto, :ref)`,
        {
          id_res: Number(id_reserva),
          id_met: Number(id_metodo_pago),
          id_con: cDep.rows[0].ID_CONCEPTO_PAGO,
          monto: deposito,
          ref: `ENT-DEP-${Date.now()}`,
        }
      );
    }

    await conn.commit();
    res.json({
      mensaje: 'Entrega registrada correctamente. Reserva En curso y bicicleta En renta.',
      saldo_cobrado: saldo70,
      deposito_cobrado: deposito,
    });
  } catch (err) {
    if (conn) await conn.rollback();
    console.error(err);
    res.status(500).json({ error: 'Error al registrar la entrega.' });
  } finally {
    if (conn) await conn.close();
  }
});

// Registrar devolución: calcula retraso (RN-12), cargos por daño, actualiza sucursal (RN-16), liquida depósito y cierra reserva
app.post('/api/mostrador/devolver', requireRole('EMPLEADO', 'ADMINISTRADOR'), async (req, res) => {
  const {
    id_reserva,
    id_bicicleta,
    id_sucursal_devolucion,
    id_metodo_pago,
    fecha_devolucion_real,
    monto_dano,
    descripcion_dano,
    checklist,
    observaciones,
  } = req.body;

  const idEmpleado = req.session.user.id_empleado;
  if (!idEmpleado) {
    return res.status(400).json({ error: 'Tu usuario no tiene un perfil de empleado asociado.' });
  }
  if (!id_reserva || !id_bicicleta || !id_sucursal_devolucion || !Array.isArray(checklist)) {
    return res.status(400).json({ error: 'Completa los datos de devolución y checklist.' });
  }

  let conn;
  try {
    conn = await getConnection();

    const infoRes = await conn.execute(
      `SELECT r.fecha_fin_prog, dr.tarifa_hora_aplicada, dr.deposito_aplicado, dr.id_detalle_reserva
       FROM bici_owner.reserva r
       JOIN bici_owner.detalle_reserva dr ON r.id_reserva = dr.id_reserva
       WHERE r.id_reserva = :id_reserva AND dr.id_bicicleta = :id_bicicleta`,
      { id_reserva: Number(id_reserva), id_bicicleta: Number(id_bicicleta) }
    );
    if (infoRes.rows.length === 0) {
      return res.status(404).json({ error: 'No se encontró el detalle de la reserva.' });
    }

    const rowInfo = infoRes.rows[0];
    const tarifaHora = Number(rowInfo.TARIFA_HORA_APLICADA || 0);
    const deposito = Number(rowInfo.DEPOSITO_APLICADO || 0);
    const idDetalle = Number(rowInfo.ID_DETALLE_RESERVA);

    const sqlDevExpr = fecha_devolucion_real
      ? `TO_TIMESTAMP(:f_dev, 'YYYY-MM-DD"T"HH24:MI')`
      : `CURRENT_TIMESTAMP`;

    const delayRes = await conn.execute(
      `SELECT ROUND((CAST(${sqlDevExpr} AS DATE) - CAST(fecha_fin_prog AS DATE)) * 24 * 60) AS min_retraso
       FROM bici_owner.reserva WHERE id_reserva = :id_reserva`,
      fecha_devolucion_real
        ? { f_dev: fecha_devolucion_real, id_reserva: Number(id_reserva) }
        : { id_reserva: Number(id_reserva) }
    );

    const minRetraso = Math.max(0, Number(delayRes.rows[0]?.MIN_RETRASO || 0));
    let recargoRetraso = 0;
    if (minRetraso > 15) {
      const horasCobrar = Math.ceil((minRetraso - 15) / 60);
      recargoRetraso = Number((horasCobrar * tarifaHora * 1.5).toFixed(2));
    }

    const cargoDano = Math.max(0, Number(monto_dano || 0));
    const totalCargos = Number((recargoRetraso + cargoDano).toFixed(2));
    const reembolsoDeposito = Math.max(0, Number((deposito - totalCargos).toFixed(2)));

    const hayFalla = checklist.some((p) => p.resultado === 'FALLA');
    const hayAjuste = checklist.some((p) => p.resultado === 'REQUIERE_AJUSTE');
    const resultadoGlobal = hayFalla ? 'CON_FALLA' : hayAjuste ? 'CON_AJUSTES' : 'APROBADA';

    const revOut = await conn.execute(
      `INSERT INTO bici_owner.revision (
         id_bicicleta, id_empleado, id_reserva, tipo_revision, resultado_global, observaciones
       ) VALUES (
         :id_bici, :id_emp, :id_res, 'DEVOLUCION', :res_glob, :obs
       ) RETURNING id_revision INTO :id_rev`,
      {
        id_bici: Number(id_bicicleta),
        id_emp: Number(idEmpleado),
        id_res: Number(id_reserva),
        res_glob: resultadoGlobal,
        obs: observaciones || 'Revisión de devolución registrada',
        id_rev: { type: oracledb.NUMBER, dir: oracledb.BIND_OUT },
      }
    );
    const idRevision = revOut.outBinds.id_rev[0];

    for (const item of checklist) {
      await conn.execute(
        `INSERT INTO bici_owner.detalle_revision (id_revision, id_punto, resultado, comentario)
         VALUES (:id_rev, :id_punto, :resultado, :comentario)`,
        {
          id_rev: idRevision,
          id_punto: Number(item.id_punto),
          resultado: item.resultado,
          comentario: item.comentario || null,
        }
      );
    }

    if (recargoRetraso > 0) {
      await conn.execute(
        `INSERT INTO bici_owner.cargo (id_reserva, id_detalle_reserva, tipo_cargo, descripcion, monto)
         VALUES (:id_res, :id_det, 'RETRASO', :desc_txt, :monto)`,
        {
          id_res: Number(id_reserva),
          id_det: idDetalle,
          desc_txt: `Retraso de ${minRetraso} minutos en devolución`,
          monto: recargoRetraso,
        }
      );
    }

    if (cargoDano > 0) {
      await conn.execute(
        `INSERT INTO bici_owner.cargo (id_reserva, id_detalle_reserva, tipo_cargo, descripcion, monto)
         VALUES (:id_res, :id_det, 'DANO', :desc_txt, :monto)`,
        {
          id_res: Number(id_reserva),
          id_det: idDetalle,
          desc_txt: descripcion_dano || 'Daño detectado en revisión de devolución',
          monto: cargoDano,
        }
      );
    }

    const estDisp = await conn.execute(
      `SELECT id_estado FROM bici_owner.estado_bicicleta WHERE nombre = 'Disponible'`
    );
    await conn.execute(
      `UPDATE bici_owner.bicicleta
       SET id_sucursal_actual = :id_suc,
           id_estado = CASE WHEN :hay_falla = 1 THEN id_estado ELSE :id_disp END
       WHERE id_bicicleta = :id_bici`,
      {
        id_suc: Number(id_sucursal_devolucion),
        hay_falla: hayFalla ? 1 : 0,
        id_disp: estDisp.rows[0].ID_ESTADO,
        id_bici: Number(id_bicicleta),
      }
    );

    const estFinal = await conn.execute(
      `SELECT id_estado_reserva FROM bici_owner.estado_reserva WHERE nombre = 'Finalizada'`
    );
    await conn.execute(
      `UPDATE bici_owner.reserva
       SET id_estado_reserva = :id_est,
           id_sucursal_devolucion = :id_suc,
           fecha_devolucion_real = ${sqlDevExpr}
       WHERE id_reserva = :id_res`,
      fecha_devolucion_real
        ? {
            id_est: estFinal.rows[0].ID_ESTADO_RESERVA,
            id_suc: Number(id_sucursal_devolucion),
            f_dev: fecha_devolucion_real,
            id_res: Number(id_reserva),
          }
        : {
            id_est: estFinal.rows[0].ID_ESTADO_RESERVA,
            id_suc: Number(id_sucursal_devolucion),
            id_res: Number(id_reserva),
          }
    );

    if (reembolsoDeposito > 0 && id_metodo_pago) {
      const cDevDep = await conn.execute(
        `SELECT id_concepto_pago FROM bici_owner.concepto_pago WHERE nombre = 'Devolución de depósito'`
      );
      await conn.execute(
        `INSERT INTO bici_owner.pago (id_reserva, id_metodo_pago, id_concepto_pago, monto, referencia_simulada)
         VALUES (:id_res, :id_met, :id_con, :monto, :ref)`,
        {
          id_res: Number(id_reserva),
          id_met: Number(id_metodo_pago),
          id_con: cDevDep.rows[0].ID_CONCEPTO_PAGO,
          monto: reembolsoDeposito,
          ref: `DEV-DEP-${Date.now()}`,
        }
      );
    }

    await conn.commit();
    res.json({
      mensaje: hayFalla
        ? 'Devolución registrada. Por falla en checklist la bicicleta pasó automáticamente a En mantenimiento (RN-14).'
        : 'Devolución registrada y bicicleta Disponible.',
      minutos_retraso: minRetraso,
      recargo_retraso: recargoRetraso,
      cargo_dano: cargoDano,
      reembolso_deposito: reembolsoDeposito,
    });
  } catch (err) {
    if (conn) await conn.rollback();
    console.error(err);
    res.status(500).json({ error: 'Error al registrar la devolución.' });
  } finally {
    if (conn) await conn.close();
  }
});

// (EMPLEADO / ADMIN)
app.get('/api/taller/ordenes', requireRole('EMPLEADO', 'ADMINISTRADOR'), async (req, res) => {
  let conn;
  try {
    conn = await getConnection();
    const result = await conn.execute(
      `SELECT om.id_orden,
              om.id_bicicleta,
              b.codigo_interno,
              b.marca,
              b.modelo,
              eb.nombre AS estado_bicicleta,
              om.descripcion_trabajo,
              om.costo_mano_obra,
              om.costo_total,
              om.estado_orden,
              om.fecha_inicio,
              om.fecha_termino
       FROM bici_owner.orden_mantenimiento om
       JOIN bici_owner.bicicleta b ON om.id_bicicleta = b.id_bicicleta
       JOIN bici_owner.estado_bicicleta eb ON b.id_estado = eb.id_estado
       ORDER BY om.id_orden DESC`
    );
    res.json(result.rows);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'No se pudieron cargar las órdenes de mantenimiento.' });
  } finally {
    if (conn) await conn.close();
  }
});

app.post('/api/taller/ordenes', requireRole('EMPLEADO', 'ADMINISTRADOR'), async (req, res) => {
  const { id_bicicleta, descripcion_trabajo, costo_mano_obra } = req.body;
  const idEmpleado = req.session.user.id_empleado;
  if (!idEmpleado) {
    return res.status(400).json({ error: 'Tu usuario no tiene un perfil de empleado asociado.' });
  }
  if (!id_bicicleta || !descripcion_trabajo) {
    return res.status(400).json({ error: 'Selecciona una bicicleta y describe el trabajo.' });
  }

  const mo = Math.max(0, Number(costo_mano_obra || 0));
  let conn;
  try {
    conn = await getConnection();
    await conn.execute(
      `INSERT INTO bici_owner.orden_mantenimiento (
         id_bicicleta, id_empleado_responsable, descripcion_trabajo, costo_mano_obra, costo_total, estado_orden
       ) VALUES (
         :id_bici, :id_emp, :desc_txt, :mo, :total, 'ABIERTA'
       )`,
      {
        id_bici: Number(id_bicicleta),
        id_emp: Number(idEmpleado),
        desc_txt: descripcion_trabajo.trim(),
        mo,
        total: mo,
      }
    );

    const estMant = await conn.execute(
      `SELECT id_estado FROM bici_owner.estado_bicicleta WHERE nombre = 'En mantenimiento'`
    );
    await conn.execute(
      `UPDATE bici_owner.bicicleta SET id_estado = :id_est WHERE id_bicicleta = :id_bici`,
      { id_est: estMant.rows[0].ID_ESTADO, id_bici: Number(id_bicicleta) }
    );

    await conn.commit();
    res.status(201).json({ mensaje: 'Orden de mantenimiento abierta.' });
  } catch (err) {
    if (conn) await conn.rollback();
    console.error(err);
    res.status(500).json({ error: 'No se pudo crear la orden de mantenimiento.' });
  } finally {
    if (conn) await conn.close();
  }
});

app.post('/api/taller/ordenes/:id/cerrar', requireRole('EMPLEADO', 'ADMINISTRADOR'), async (req, res) => {
  const { estado_final_bici } = req.body;
  const estadoDestino = ['Disponible', 'Fuera de servicio', 'Dada de baja'].includes(estado_final_bici)
    ? estado_final_bici
    : 'Disponible';

  let conn;
  try {
    conn = await getConnection();
    const ordRes = await conn.execute(
      `SELECT id_bicicleta FROM bici_owner.orden_mantenimiento WHERE id_orden = :id_orden`,
      { id_orden: Number(req.params.id) }
    );
    if (ordRes.rows.length === 0) {
      return res.status(404).json({ error: 'Orden no encontrada.' });
    }
    const idBici = Number(ordRes.rows[0].ID_BICICLETA);

    await conn.execute(
      `UPDATE bici_owner.orden_mantenimiento
       SET estado_orden = 'CERRADA', fecha_termino = CURRENT_TIMESTAMP
       WHERE id_orden = :id_orden`,
      { id_orden: Number(req.params.id) }
    );

    const estRes = await conn.execute(
      `SELECT id_estado FROM bici_owner.estado_bicicleta WHERE nombre = :nombre_est`,
      { nombre_est: estadoDestino }
    );

    await conn.execute(
      `UPDATE bici_owner.bicicleta SET id_estado = :id_est WHERE id_bicicleta = :id_bici`,
      { id_est: estRes.rows[0].ID_ESTADO, id_bici: idBici }
    );

    await conn.commit();
    res.json({ mensaje: `Orden cerrada. Bicicleta actualizada a ${estadoDestino}.` });
  } catch (err) {
    if (conn) await conn.rollback();
    console.error(err);
    res.status(500).json({ error: 'No se pudo cerrar la orden de mantenimiento.' });
  } finally {
    if (conn) await conn.close();
  }
});


//  (ADMINISTRADOR)
// Actualizar tarifa vigente 
app.post('/api/admin/tarifas', requireRole('ADMINISTRADOR'), async (req, res) => {
  const { id_tipo, precio_hora, precio_dia } = req.body;
  const ph = Number(precio_hora);
  const pd = Number(precio_dia);

  if (!id_tipo || !ph || !pd || ph <= 0 || pd <= ph) {
    return res.status(400).json({ error: 'Indica un precio por hora mayor a 0 y un precio por día mayor al de hora.' });
  }

  let conn;
  try {
    conn = await getConnection();

    await conn.execute(
      `UPDATE bici_owner.tarifa
       SET vigente_hasta = CURRENT_TIMESTAMP
       WHERE id_tipo = :id_tipo
         AND (vigente_hasta IS NULL OR vigente_hasta > CURRENT_TIMESTAMP)`,
      { id_tipo: Number(id_tipo) }
    );

    await conn.execute(
      `INSERT INTO bici_owner.tarifa (id_tipo, precio_hora, precio_dia, vigente_desde, vigente_hasta)
       VALUES (:id_tipo, :ph, :pd, CURRENT_TIMESTAMP + INTERVAL '1' SECOND, NULL)`,
      { id_tipo: Number(id_tipo), ph, pd }
    );

    await conn.commit();
    res.status(201).json({
      mensaje: 'Nueva tarifa vigente creada (RN-17: las rentas anteriores conservan su precio).',
    });
  } catch (err) {
    if (conn) await conn.rollback();
    console.error(err);
    res.status(500).json({ error: 'No se pudo actualizar la tarifa.' });
  } finally {
    if (conn) await conn.close();
  }
});

// Reportes gerenciales 
app.get('/api/admin/reportes', requireRole('ADMINISTRADOR'), async (req, res) => {
  let conn;
  try {
    conn = await getConnection();

    const ingresosSucursal = await conn.execute(
      `SELECT s.nombre AS sucursal, NVL(SUM(p.monto), 0) AS total_ingresos
       FROM bici_owner.sucursal s
       LEFT JOIN bici_owner.reserva r ON s.id_sucursal = r.id_sucursal_recogida
       LEFT JOIN bici_owner.pago p ON r.id_reserva = p.id_reserva
       LEFT JOIN bici_owner.concepto_pago cp ON p.id_concepto_pago = cp.id_concepto_pago AND cp.es_ingreso = 'S'
       GROUP BY s.id_sucursal, s.nombre
       ORDER BY s.id_sucursal`
    );

    const topBicis = await conn.execute(
      `SELECT b.codigo_interno, b.marca, b.modelo, COUNT(dr.id_detalle_reserva) AS total_reservas
       FROM bici_owner.bicicleta b
       LEFT JOIN bici_owner.detalle_reserva dr ON b.id_bicicleta = dr.id_bicicleta
       GROUP BY b.id_bicicleta, b.codigo_interno, b.marca, b.modelo
       ORDER BY total_reservas DESC, b.codigo_interno ASC
       FETCH FIRST 5 ROWS ONLY`
    );

    const alertasRn15 = await conn.execute(
      `SELECT codigo_interno, sucursal_actual, estado_bicicleta, dias_sin_revision
       FROM bici_owner.v_alertas_revision_periodica
       ORDER BY dias_sin_revision DESC NULLS FIRST, codigo_interno`
    );

    res.json({
      ingresos_sucursal: ingresosSucursal.rows,
      top_bicicletas: topBicis.rows,
      alertas_sin_revision: alertasRn15.rows,
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'No se pudieron cargar los reportes.' });
  } finally {
    if (conn) await conn.close();
  }
});



app.get('/api/reportes/graficas', requireRole('EMPLEADO', 'ADMINISTRADOR'), async (req, res) => {
  let conn;
  try {
    conn = await getConnection();

    const ingRes = await conn.execute(
      `SELECT s.nombre AS sucursal,
              NVL(SUM(p.monto), 0) AS total_ingresos
       FROM bici_owner.sucursal s
       LEFT JOIN bici_owner.reserva r ON s.id_sucursal = r.id_sucursal_recogida
       LEFT JOIN bici_owner.pago p ON r.id_reserva = p.id_reserva
            AND p.id_concepto_pago IN (
              SELECT id_concepto_pago FROM bici_owner.concepto_pago
              WHERE nombre != 'Devolución de depósito'
            )
       GROUP BY s.id_sucursal, s.nombre
       ORDER BY total_ingresos DESC`
    );

    const topRes = await conn.execute(
      `SELECT * FROM (
         SELECT b.codigo_interno,
                COUNT(dr.id_detalle_reserva) AS total_rentas
         FROM bici_owner.bicicleta b
         LEFT JOIN bici_owner.detalle_reserva dr ON b.id_bicicleta = dr.id_bicicleta
         GROUP BY b.id_bicicleta, b.codigo_interno
         ORDER BY total_rentas DESC, b.codigo_interno ASC
       ) WHERE ROWNUM <= 5`
    );

    res.json({
      ingresosPorSucursal: ingRes.rows.map((r) => ({
        sucursal: r.SUCURSAL,
        total: Number(r.TOTAL_INGRESOS || 0),
      })),
      topBicicletas: topRes.rows.map((r) => ({
        codigo: r.CODIGO_INTERNO,
        rentas: Number(r.TOTAL_RENTAS || 0),
      })),
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'No se pudieron cargar los datos de las gráficas.' });
  } finally {
    if (conn) await conn.close();
  }
});


// CRUD ADMINISTRACIÓN (ADMINISTRADOR)


// --- BICICLETAS + CAMBIO MANUAL DE ESTADO CON MOTIVO ---
app.get('/api/admin/bicicletas', requireRole('ADMINISTRADOR'), async (req, res) => {
  let conn;
  try {
    conn = await getConnection();
    const [bicis, estados, sucursales, tipos] = await Promise.all([
      conn.execute(
        `SELECT b.id_bicicleta, b.codigo_interno, b.numero_serie, b.id_tipo,
                tb.nombre AS tipo_nombre, b.id_sucursal_actual, s.nombre AS sucursal_nombre,
                b.id_estado, eb.nombre AS estado_nombre, b.marca, b.modelo, b.rodada,
                b.numero_velocidades, b.talla_cuadro, b.color, b.anio,
                TO_CHAR(b.fecha_adquisicion, 'YYYY-MM-DD') AS fecha_adquisicion,
                b.costo_adquisicion, b.url_fotografia, b.autonomia_km, b.capacidad_bateria
         FROM bici_owner.bicicleta b
         JOIN bici_owner.tipo_bicicleta tb ON b.id_tipo = tb.id_tipo
         JOIN bici_owner.sucursal s ON b.id_sucursal_actual = s.id_sucursal
         JOIN bici_owner.estado_bicicleta eb ON b.id_estado = eb.id_estado
         ORDER BY b.id_bicicleta DESC`
      ),
      conn.execute(`SELECT id_estado, nombre FROM bici_owner.estado_bicicleta ORDER BY id_estado`),
      conn.execute(`SELECT id_sucursal, nombre FROM bici_owner.sucursal ORDER BY id_sucursal`),
      conn.execute(`SELECT id_tipo, nombre FROM bici_owner.tipo_bicicleta ORDER BY id_tipo`),
    ]);

    res.json({
      bicicletas: bicis.rows,
      estados: estados.rows,
      sucursales: sucursales.rows,
      tipos: tipos.rows,
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'No se pudo cargar el inventario de bicicletas.' });
  } finally {
    if (conn) await conn.close();
  }
});

app.post('/api/admin/bicicletas', requireRole('ADMINISTRADOR'), async (req, res) => {
  const {
    codigo_interno, numero_serie, id_tipo, id_sucursal_actual, id_estado,
    marca, modelo, rodada, numero_velocidades, talla_cuadro, color,
    anio, fecha_adquisicion, costo_adquisicion, url_fotografia,
    autonomia_km, capacidad_bateria,
  } = req.body;

  if (!codigo_interno || !numero_serie || !id_tipo || !id_sucursal_actual || !id_estado || !marca || !modelo || !rodada || !color || !fecha_adquisicion || costo_adquisicion === undefined) {
    return res.status(400).json({ error: 'Completa los campos obligatorios de la bicicleta.' });
  }

  let conn;
  try {
    conn = await getConnection();
    const ins = await conn.execute(
      `INSERT INTO bici_owner.bicicleta (
         codigo_interno, numero_serie, id_tipo, id_sucursal_actual, id_estado,
         marca, modelo, rodada, numero_velocidades, talla_cuadro, color,
         anio, fecha_adquisicion, costo_adquisicion, url_fotografia,
         autonomia_km, capacidad_bateria
       ) VALUES (
         :cod, :serie, :tipo, :suc, :est,
         :marca, :modelo, :rodada, :vel, :talla, :color,
         :anio, TO_DATE(:f_adq, 'YYYY-MM-DD'), :costo, :foto,
         :autonomia, :bateria
       ) RETURNING id_bicicleta INTO :id_bici`,
      {
        cod: codigo_interno.trim().toUpperCase(),
        serie: numero_serie.trim(),
        tipo: Number(id_tipo),
        suc: Number(id_sucursal_actual),
        est: Number(id_estado),
        marca: marca.trim(),
        modelo: modelo.trim(),
        rodada: rodada.trim(),
        vel: numero_velocidades !== '' && numero_velocidades != null ? Number(numero_velocidades) : null,
        talla: talla_cuadro ? talla_cuadro.trim() : null,
        color: color.trim(),
        anio: anio !== '' && anio != null ? Number(anio) : null,
        f_adq: fecha_adquisicion,
        costo: Number(costo_adquisicion),
        foto: url_fotografia ? url_fotografia.trim() : null,
        autonomia: autonomia_km !== '' && autonomia_km != null ? Number(autonomia_km) : null,
        bateria: capacidad_bateria ? capacidad_bateria.trim() : null,
        id_bici: { type: oracledb.NUMBER, dir: oracledb.BIND_OUT },
      }
    );

    const nuevoId = ins.outBinds.id_bici[0];
    await conn.execute(
      `INSERT INTO bici_owner.historial_estado_bicicleta (
         id_bicicleta, id_estado_anterior, id_estado_nuevo, id_usuario, motivo
       ) VALUES (:id_bici, NULL, :id_est, :id_usr, 'Alta de bicicleta en inventario')`,
      {
        id_bici: nuevoId,
        id_est: Number(id_estado),
        id_usr: Number(req.session.user.id_usuario),
      }
    );

    await conn.commit();
    res.status(201).json({ mensaje: 'Bicicleta registrada correctamente.', id_bicicleta: nuevoId });
  } catch (err) {
    if (conn) await conn.rollback();
    console.error(err);
    res.status(400).json({ error: 'No se pudo registrar la bicicleta. Revisa código (AAA-000), serie y datos.' });
  } finally {
    if (conn) await conn.close();
  }
});

app.put('/api/admin/bicicletas/:id', requireRole('ADMINISTRADOR'), async (req, res) => {
  const idBici = Number(req.params.id);
  const {
    codigo_interno, numero_serie, id_tipo, id_sucursal_actual, id_estado,
    marca, modelo, rodada, numero_velocidades, talla_cuadro, color,
    anio, fecha_adquisicion, costo_adquisicion, url_fotografia,
    autonomia_km, capacidad_bateria, motivo_cambio,
  } = req.body;

  let conn;
  try {
    conn = await getConnection();
    const prev = await conn.execute(
      `SELECT id_estado FROM bici_owner.bicicleta WHERE id_bicicleta = :id_bici`,
      { id_bici: idBici }
    );
    if (prev.rows.length === 0) {
      return res.status(404).json({ error: 'Bicicleta no encontrada.' });
    }
    const estadoAnterior = Number(prev.rows[0].ID_ESTADO);
    const estadoNuevo = Number(id_estado);

    if (estadoAnterior !== estadoNuevo && (!motivo_cambio || !motivo_cambio.trim())) {
      return res.status(400).json({ error: 'Indica el motivo del cambio de estado de la bicicleta.' });
    }

    await conn.execute(
      `UPDATE bici_owner.bicicleta
       SET codigo_interno = :cod,
           numero_serie = :serie,
           id_tipo = :tipo,
           id_sucursal_actual = :suc,
           id_estado = :est,
           marca = :marca,
           modelo = :modelo,
           rodada = :rodada,
           numero_velocidades = :vel,
           talla_cuadro = :talla,
           color = :color,
           anio = :anio,
           fecha_adquisicion = TO_DATE(:f_adq, 'YYYY-MM-DD'),
           costo_adquisicion = :costo,
           url_fotografia = :foto,
           autonomia_km = :autonomia,
           capacidad_bateria = :bateria
       WHERE id_bicicleta = :id_bici`,
      {
        id_bici: idBici,
        cod: codigo_interno.trim().toUpperCase(),
        serie: numero_serie.trim(),
        tipo: Number(id_tipo),
        suc: Number(id_sucursal_actual),
        est: estadoNuevo,
        marca: marca.trim(),
        modelo: modelo.trim(),
        rodada: rodada.trim(),
        vel: numero_velocidades !== '' && numero_velocidades != null ? Number(numero_velocidades) : null,
        talla: talla_cuadro ? talla_cuadro.trim() : null,
        color: color.trim(),
        anio: anio !== '' && anio != null ? Number(anio) : null,
        f_adq: fecha_adquisicion,
        costo: Number(costo_adquisicion),
        foto: url_fotografia ? url_fotografia.trim() : null,
        autonomia: autonomia_km !== '' && autonomia_km != null ? Number(autonomia_km) : null,
        bateria: capacidad_bateria ? capacidad_bateria.trim() : null,
      }
    );

    if (estadoAnterior !== estadoNuevo) {
      await conn.execute(
        `INSERT INTO bici_owner.historial_estado_bicicleta (
           id_bicicleta, id_estado_anterior, id_estado_nuevo, id_usuario, motivo
         ) VALUES (:id_bici, :est_ant, :est_nvo, :id_usr, :motivo)`,
        {
          id_bici: idBici,
          est_ant: estadoAnterior,
          est_nvo: estadoNuevo,
          id_usr: Number(req.session.user.id_usuario),
          motivo: motivo_cambio.trim(),
        }
      );
    }

    await conn.commit();
    res.json({ mensaje: 'Bicicleta actualizada correctamente.' });
  } catch (err) {
    if (conn) await conn.rollback();
    console.error(err);
    res.status(400).json({ error: 'No se pudo actualizar la bicicleta.' });
  } finally {
    if (conn) await conn.close();
  }
});

app.delete('/api/admin/bicicletas/:id', requireRole('ADMINISTRADOR'), async (req, res) => {
  const idBici = Number(req.params.id);
  let conn;
  try {
    conn = await getConnection();
    await conn.execute(`DELETE FROM bici_owner.historial_estado_bicicleta WHERE id_bicicleta = :id_bici`, { id_bici: idBici });
    await conn.execute(`DELETE FROM bici_owner.bicicleta WHERE id_bicicleta = :id_bici`, { id_bici: idBici });
    await conn.commit();
    res.json({ mensaje: 'Bicicleta eliminada.' });
  } catch (err) {
    if (conn) await conn.rollback();
    console.error(err);
    res.status(400).json({ error: 'No se puede eliminar la bicicleta porque tiene reservas o revisiones asociadas.' });
  } finally {
    if (conn) await conn.close();
  }
});

// --- TIPOS DE BICICLETA ---
app.get('/api/admin/tipos', requireRole('ADMINISTRADOR'), async (req, res) => {
  let conn;
  try {
    conn = await getConnection();
    const r = await conn.execute(
      `SELECT id_tipo, nombre, descripcion, deposito_garantia, edad_estatura_rec
       FROM bici_owner.tipo_bicicleta ORDER BY id_tipo`
    );
    res.json(r.rows);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'No se pudieron cargar los tipos de bicicleta.' });
  } finally {
    if (conn) await conn.close();
  }
});

app.post('/api/admin/tipos', requireRole('ADMINISTRADOR'), async (req, res) => {
  const { nombre, descripcion, deposito_garantia, edad_estatura_rec } = req.body;
  if (!nombre || !descripcion || deposito_garantia === undefined || !edad_estatura_rec) {
    return res.status(400).json({ error: 'Completa todos los campos del tipo de bicicleta.' });
  }
  let conn;
  try {
    conn = await getConnection();
    await conn.execute(
      `INSERT INTO bici_owner.tipo_bicicleta (nombre, descripcion, deposito_garantia, edad_estatura_rec)
       VALUES (:nom, :desc_txt, :dep, :edad)`,
      {
        nom: nombre.trim(),
        desc_txt: descripcion.trim(),
        dep: Number(deposito_garantia),
        edad: edad_estatura_rec.trim(),
      }
    );
    await conn.commit();
    res.status(201).json({ mensaje: 'Tipo de bicicleta creado.' });
  } catch (err) {
    if (conn) await conn.rollback();
    console.error(err);
    res.status(400).json({ error: 'No se pudo crear el tipo de bicicleta.' });
  } finally {
    if (conn) await conn.close();
  }
});

app.put('/api/admin/tipos/:id', requireRole('ADMINISTRADOR'), async (req, res) => {
  const { nombre, descripcion, deposito_garantia, edad_estatura_rec } = req.body;
  let conn;
  try {
    conn = await getConnection();
    await conn.execute(
      `UPDATE bici_owner.tipo_bicicleta
       SET nombre = :nom, descripcion = :desc_txt, deposito_garantia = :dep, edad_estatura_rec = :edad
       WHERE id_tipo = :id_tipo`,
      {
        id_tipo: Number(req.params.id),
        nom: nombre.trim(),
        desc_txt: descripcion.trim(),
        dep: Number(deposito_garantia),
        edad: edad_estatura_rec.trim(),
      }
    );
    await conn.commit();
    res.json({ mensaje: 'Tipo de bicicleta actualizado.' });
  } catch (err) {
    if (conn) await conn.rollback();
    console.error(err);
    res.status(400).json({ error: 'No se pudo actualizar el tipo de bicicleta.' });
  } finally {
    if (conn) await conn.close();
  }
});

app.delete('/api/admin/tipos/:id', requireRole('ADMINISTRADOR'), async (req, res) => {
  let conn;
  try {
    conn = await getConnection();
    await conn.execute(`DELETE FROM bici_owner.tipo_bicicleta WHERE id_tipo = :id_tipo`, { id_tipo: Number(req.params.id) });
    await conn.commit();
    res.json({ mensaje: 'Tipo de bicicleta eliminado.' });
  } catch (err) {
    if (conn) await conn.rollback();
    console.error(err);
    res.status(400).json({ error: 'No se puede eliminar un tipo que ya tiene bicicletas o tarifas asignadas.' });
  } finally {
    if (conn) await conn.close();
  }
});

// --- TEMPORADAS ---
app.get('/api/admin/temporadas', requireRole('ADMINISTRADOR'), async (req, res) => {
  let conn;
  try {
    conn = await getConnection();
    const r = await conn.execute(
      `SELECT id_temporada, nombre,
              TO_CHAR(fecha_inicio, 'YYYY-MM-DD') AS fecha_inicio,
              TO_CHAR(fecha_fin, 'YYYY-MM-DD') AS fecha_fin,
              porcentaje_incremento
       FROM bici_owner.temporada ORDER BY fecha_inicio DESC`
    );
    res.json(r.rows);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'No se pudieron cargar las temporadas.' });
  } finally {
    if (conn) await conn.close();
  }
});

app.post('/api/admin/temporadas', requireRole('ADMINISTRADOR'), async (req, res) => {
  const { nombre, fecha_inicio, fecha_fin, porcentaje_incremento } = req.body;
  if (!nombre || !fecha_inicio || !fecha_fin || porcentaje_incremento === undefined) {
    return res.status(400).json({ error: 'Completa todos los campos de la temporada.' });
  }
  let conn;
  try {
    conn = await getConnection();
    await conn.execute(
      `INSERT INTO bici_owner.temporada (nombre, fecha_inicio, fecha_fin, porcentaje_incremento)
       VALUES (:nom, TO_DATE(:f_ini, 'YYYY-MM-DD'), TO_DATE(:f_fin, 'YYYY-MM-DD'), :pct)`,
      {
        nom: nombre.trim(),
        f_ini: fecha_inicio,
        f_fin: fecha_fin,
        pct: Number(porcentaje_incremento),
      }
    );
    await conn.commit();
    res.status(201).json({ mensaje: 'Temporada registrada.' });
  } catch (err) {
    if (conn) await conn.rollback();
    console.error(err);
    res.status(400).json({ error: 'No se pudo registrar la temporada. Verifica fechas y porcentaje (> 0).' });
  } finally {
    if (conn) await conn.close();
  }
});

app.put('/api/admin/temporadas/:id', requireRole('ADMINISTRADOR'), async (req, res) => {
  const { nombre, fecha_inicio, fecha_fin, porcentaje_incremento } = req.body;
  let conn;
  try {
    conn = await getConnection();
    await conn.execute(
      `UPDATE bici_owner.temporada
       SET nombre = :nom,
           fecha_inicio = TO_DATE(:f_ini, 'YYYY-MM-DD'),
           fecha_fin = TO_DATE(:f_fin, 'YYYY-MM-DD'),
           porcentaje_incremento = :pct
       WHERE id_temporada = :id_temp`,
      {
        id_temp: Number(req.params.id),
        nom: nombre.trim(),
        f_ini: fecha_inicio,
        f_fin: fecha_fin,
        pct: Number(porcentaje_incremento),
      }
    );
    await conn.commit();
    res.json({ mensaje: 'Temporada actualizada.' });
  } catch (err) {
    if (conn) await conn.rollback();
    console.error(err);
    res.status(400).json({ error: 'No se pudo actualizar la temporada.' });
  } finally {
    if (conn) await conn.close();
  }
});

app.delete('/api/admin/temporadas/:id', requireRole('ADMINISTRADOR'), async (req, res) => {
  let conn;
  try {
    conn = await getConnection();
    await conn.execute(`DELETE FROM bici_owner.temporada WHERE id_temporada = :id_temp`, { id_temp: Number(req.params.id) });
    await conn.commit();
    res.json({ mensaje: 'Temporada eliminada.' });
  } catch (err) {
    if (conn) await conn.rollback();
    console.error(err);
    res.status(400).json({ error: 'No se pudo eliminar la temporada.' });
  } finally {
    if (conn) await conn.close();
  }
});

// --- SUCURSALES ---
app.get('/api/admin/sucursales', requireRole('ADMINISTRADOR'), async (req, res) => {
  let conn;
  try {
    conn = await getConnection();
    const r = await conn.execute(
      `SELECT id_sucursal, nombre, direccion, colonia_barrio, telefono, latitud, longitud, activa
       FROM bici_owner.sucursal ORDER BY id_sucursal`
    );
    res.json(r.rows);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'No se pudieron cargar las sucursales.' });
  } finally {
    if (conn) await conn.close();
  }
});

app.post('/api/admin/sucursales', requireRole('ADMINISTRADOR'), async (req, res) => {
  const { nombre, direccion, colonia_barrio, telefono, latitud, longitud, activa } = req.body;
  if (!nombre || !direccion || !colonia_barrio || !telefono || latitud === undefined || longitud === undefined) {
    return res.status(400).json({ error: 'Completa todos los campos de la sucursal.' });
  }
  let conn;
  try {
    conn = await getConnection();
    await conn.execute(
      `INSERT INTO bici_owner.sucursal (nombre, direccion, colonia_barrio, telefono, latitud, longitud, activa)
       VALUES (:nom, :dir, :barrio, :tel, :lat, :lng, :act)`,
      {
        nom: nombre.trim(),
        dir: direccion.trim(),
        barrio: colonia_barrio.trim(),
        tel: telefono.trim(),
        lat: Number(latitud),
        lng: Number(longitud),
        act: activa === 'N' ? 'N' : 'S',
      }
    );
    await conn.commit();
    res.status(201).json({ mensaje: 'Sucursal creada.' });
  } catch (err) {
    if (conn) await conn.rollback();
    console.error(err);
    res.status(400).json({ error: 'No se pudo crear la sucursal. Verifica coordenadas y nombre único.' });
  } finally {
    if (conn) await conn.close();
  }
});

app.put('/api/admin/sucursales/:id', requireRole('ADMINISTRADOR'), async (req, res) => {
  const { nombre, direccion, colonia_barrio, telefono, latitud, longitud, activa } = req.body;
  let conn;
  try {
    conn = await getConnection();
    await conn.execute(
      `UPDATE bici_owner.sucursal
       SET nombre = :nom, direccion = :dir, colonia_barrio = :barrio,
           telefono = :tel, latitud = :lat, longitud = :lng, activa = :act
       WHERE id_sucursal = :id_suc`,
      {
        id_suc: Number(req.params.id),
        nom: nombre.trim(),
        dir: direccion.trim(),
        barrio: colonia_barrio.trim(),
        tel: telefono.trim(),
        lat: Number(latitud),
        lng: Number(longitud),
        act: activa === 'N' ? 'N' : 'S',
      }
    );
    await conn.commit();
    res.json({ mensaje: 'Sucursal actualizada.' });
  } catch (err) {
    if (conn) await conn.rollback();
    console.error(err);
    res.status(400).json({ error: 'No se pudo actualizar la sucursal.' });
  } finally {
    if (conn) await conn.close();
  }
});

// --- USUARIOS ---
app.post('/api/admin/usuarios', requireRole('ADMINISTRADOR'), async (req, res) => {
  const {
    correo,
    password,
    id_rol,
    estado_cuenta,
    id_sucursal,
    nombres,
    apellidos,
    puesto,
  } = req.body;

  if (!correo || !password || !id_rol) {
    return res.status(400).json({ error: 'Indica correo, contraseña y rol.' });
  }

  let conn;
  try {
    conn = await getConnection();

    const rolRes = await conn.execute(
      `SELECT nombre FROM bici_owner.rol WHERE id_rol = :id_rol`,
      { id_rol: Number(id_rol) }
    );
    const nombreRol = rolRes.rows[0]?.NOMBRE;

    if (nombreRol === 'EMPLEADO' && (!id_sucursal || !nombres || !apellidos || !puesto)) {
      return res.status(400).json({
        error: 'Para rol EMPLEADO indica sucursal, nombres, apellidos y puesto.',
      });
    }

    const hash = await bcrypt.hash(password, 10);

    const usrOut = await conn.execute(
      `INSERT INTO bici_owner.usuario (id_rol, correo, password_hash, estado_cuenta)
       VALUES (:rol, :correo, :hash, :estado)
       RETURNING id_usuario INTO :id_usuario`,
      {
        rol: Number(id_rol),
        correo: correo.trim().toLowerCase(),
        hash,
        estado: estado_cuenta === 'BLOQUEADA' ? 'BLOQUEADA' : 'ACTIVA',
        id_usuario: { type: oracledb.NUMBER, dir: oracledb.BIND_OUT },
      }
    );
    const idUsuario = usrOut.outBinds.id_usuario[0];

    if (nombreRol === 'EMPLEADO') {
      await conn.execute(
        `INSERT INTO bici_owner.empleado (id_usuario, id_sucursal, nombres, apellidos, puesto)
         VALUES (:id_usr, :id_suc, :nombres, :apellidos, :puesto)`,
        {
          id_usr: idUsuario,
          id_suc: Number(id_sucursal),
          nombres: nombres.trim(),
          apellidos: apellidos.trim(),
          puesto: puesto.trim(),
        }
      );
    }

    await conn.commit();
    res.status(201).json({ mensaje: 'Usuario creado correctamente.' });
  } catch (err) {
    if (conn) await conn.rollback();
    console.error(err);
    res.status(400).json({ error: 'No se pudo crear el usuario. Verifica correo y datos de empleado.' });
  } finally {
    if (conn) await conn.close();
  }
});

app.post('/api/admin/usuarios', requireRole('ADMINISTRADOR'), async (req, res) => {
  const { correo, password, id_rol, estado_cuenta } = req.body;
  if (!correo || !password || !id_rol) {
    return res.status(400).json({ error: 'Indica correo, contraseña y rol.' });
  }
  let conn;
  try {
    conn = await getConnection();
    const hash = await bcrypt.hash(password, 10);
    await conn.execute(
      `INSERT INTO bici_owner.usuario (id_rol, correo, password_hash, estado_cuenta)
       VALUES (:rol, :correo, :hash, :estado)`,
      {
        rol: Number(id_rol),
        correo: correo.trim().toLowerCase(),
        hash,
        estado: estado_cuenta === 'BLOQUEADA' ? 'BLOQUEADA' : 'ACTIVA',
      }
    );
    await conn.commit();
    res.status(201).json({ mensaje: 'Usuario creado.' });
  } catch (err) {
    if (conn) await conn.rollback();
    console.error(err);
    res.status(400).json({ error: 'No se pudo crear el usuario (verifica si el correo ya existe).' });
  } finally {
    if (conn) await conn.close();
  }
});

app.put('/api/admin/usuarios/:id', requireRole('ADMINISTRADOR'), async (req, res) => {
  const { id_rol, estado_cuenta } = req.body;
  if (!['ACTIVA', 'BLOQUEADA'].includes(estado_cuenta)) {
    return res.status(400).json({ error: 'Estado de cuenta inválido.' });
  }
  let conn;
  try {
    conn = await getConnection();
    await conn.execute(
      `UPDATE bici_owner.usuario
       SET id_rol = :rol, estado_cuenta = :estado
       WHERE id_usuario = :id_usr`,
      {
        id_usr: Number(req.params.id),
        rol: Number(id_rol),
        estado: estado_cuenta,
      }
    );
    await conn.commit();
    res.json({ mensaje: 'Usuario actualizado.' });
  } catch (err) {
    if (conn) await conn.rollback();
    console.error(err);
    res.status(400).json({ error: 'No se pudo actualizar el usuario.' });
  } finally {
    if (conn) await conn.close();
  }
});



const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Padiuxhi Bike listo en http://localhost:${PORT}`);
});
