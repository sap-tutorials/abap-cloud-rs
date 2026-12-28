'use strict';

/**
 * Convert SAP CAP CSN entity definitions into `ExternalTableDef` schemas
 * consumable by `abap-cloud-rs` (`lower_workspace_with_tables`).
 */

/**
 * Convert a camelCase or mixedCase CAP element name into an ABAP uppercase column name.
 * Examples:
 * - `ID` -> `ID`
 * - `book_ID` -> `BOOK_ID`
 * - `totalPrice` -> `TOTAL_PRICE`
 * - `currency_code` -> `CURRENCY_CODE`
 */
function toAbapIdentifier(name) {
  return String(name)
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/[^A-Za-z0-9_]/g, '_')
    .replace(/_+/g, '_')
    .replace(/^_+|_+$/g, '')
    .toUpperCase();
}

/**
 * Map a CAP CSN element type to an `ExternalColumnDef` type descriptor.
 * Returns `null` for non-persisted / association / composition / virtual elements.
 */
function mapCsnElement(elName, elDef) {
  if (!elDef || elDef.virtual) return null;
  const rawType = String(elDef.type || '');
  if (
    rawType === 'cds.Association' ||
    rawType === 'cds.Composition' ||
    elDef.items ||
    elDef.elements
  ) {
    return null;
  }

  const abapColName = toAbapIdentifier(elName);
  const base = {
    name: abapColName,
    externalName: elName,
    key: Boolean(elDef.key),
  };

  switch (rawType) {
    case 'cds.UUID':
      return { ...base, type: 'uuid', length: 36 };
    case 'cds.String':
    case 'cds.LargeString':
      return { ...base, type: 'string' };
    case 'cds.Boolean':
      return { ...base, type: 'bool' };
    case 'cds.UInt8':
    case 'cds.Int16':
    case 'cds.Int32':
    case 'cds.Integer':
      return { ...base, type: 'int4' };
    case 'cds.Int64':
    case 'cds.Integer64':
      return { ...base, type: 'int8' };
    case 'cds.Double':
      return { ...base, type: 'float' };
    case 'cds.Decimal':
    case 'cds.DecimalFloat': {
      const precision = Number(elDef.precision) || 15;
      const scale = Number(elDef.scale) || 2;
      // ABAP `TYPE p LENGTH l DECIMALS d` holds `(2 * l - 1)` total digits.
      const abapLen = Math.max(1, Math.min(16, Math.ceil((precision + 1) / 2)));
      return {
        ...base,
        type: 'packed',
        length: abapLen,
        decimals: Math.max(0, Math.min(14, scale)),
      };
    }
    case 'cds.Date':
      return { ...base, type: 'date' };
    case 'cds.Time':
      return { ...base, type: 'time' };
    case 'cds.DateTime':
    case 'cds.Timestamp':
      return { ...base, type: 'utclong' };
    case 'cds.Binary':
    case 'cds.LargeBinary':
      return { ...base, type: 'xstring' };
    default:
      // Custom CDS scalar type alias fallback
      if (rawType) {
        return { ...base, type: 'string' };
      }
      return null;
  }
}

/**
 * Derive short ABAP table name from a qualified CAP entity name.
 * E.g. `BookshopService.Books` -> `BOOKS`, `my.bookshop.OrderItems` -> `ORDER_ITEMS`.
 */
function defaultAbapTableName(entityName) {
  const short = String(entityName).split('.').pop();
  return toAbapIdentifier(short);
}

/**
 * Convert a single CAP CSN entity definition into an `ExternalTableDef`.
 */
function csnEntityToAbapTable(entityName, entityDef, options = {}) {
  const abapName = (options.abapName || defaultAbapTableName(entityName)).toUpperCase();
  const elements = entityDef?.elements || {};
  const columns = [];
  const keyFields = [];
  const seen = new Set();

  for (const [elName, elDef] of Object.entries(elements)) {
    const col = mapCsnElement(elName, elDef);
    if (!col || seen.has(col.name)) continue;
    seen.add(col.name);
    columns.push(col);
    if (col.key) {
      keyFields.push(col.name);
    }
  }

  return {
    name: abapName,
    externalName: entityName,
    keyFields,
    columns,
  };
}

/**
 * Convert all (or selected) entities from a CAP CSN model or CAP Service `srv.entities` map.
 * @param {Record<string, any>} entityMap - `srv.entities` or `csn.definitions`
 * @param {string[]} [onlyNames] - Optional list of entity names to include
 */
function csnEntitiesToAbapTables(entityMap, onlyNames) {
  const defs = entityMap?.definitions ? entityMap.definitions : entityMap || {};
  const filterSet = Array.isArray(onlyNames) && onlyNames.length > 0
    ? new Set(onlyNames.map((n) => n.toLowerCase()))
    : null;

  const tables = [];
  const seenAbapNames = new Set();

  for (const [name, def] of Object.entries(defs)) {
    if (!def || (def.kind && def.kind !== 'entity')) continue;
    const fqName = def.name || name;
    const shortName = fqName.split('.').pop();
    if (
      filterSet &&
      !filterSet.has(name.toLowerCase()) &&
      !filterSet.has(fqName.toLowerCase()) &&
      !filterSet.has(shortName.toLowerCase())
    ) {
      continue;
    }
    const tbl = csnEntityToAbapTable(fqName, def);
    if (tbl.columns.length === 0 || seenAbapNames.has(tbl.name)) continue;
    seenAbapNames.add(tbl.name);
    tables.push(tbl);
  }
  return tables;
}

module.exports = {
  csnEntitiesToAbapTables,
  csnEntityToAbapTable,
  defaultAbapTableName,
  toAbapIdentifier,
};
