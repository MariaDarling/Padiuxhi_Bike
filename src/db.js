require('dotenv').config();
const oracledb = require('oracledb');


oracledb.outFormat = oracledb.OUT_FORMAT_OBJECT;

const dbConfig = {
  user: process.env.ORACLE_USER,
  password: process.env.ORACLE_PASSWORD,
  connectString: process.env.ORACLE_CONNECT_STRING,
};

async function getConnection() {
  const conn = await oracledb.getConnection(dbConfig);
  await conn.execute(`ALTER SESSION SET TIME_ZONE = 'America/Mexico_City'`);
  return conn;
}

module.exports = { getConnection, oracledb };