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
 * Map a CAP CSN scalar element type to an `ExternalColumnDef` type descriptor.
 * Returns `null` for non-persisted / association / composition / array / virtual elements.
 */
function mapCsnElement(elName, elDef, overrides = {}) {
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
  const isLocalized = Boolean(overrides.localized || elDef.localized);
  const base = {
    name: abapColName,
    externalName: elName,
    key: Boolean(overrides.key || elDef.key),
    ...(isLocalized ? { localized: true } : {}),
  };

  switch (rawType) {
    case 'cds.UUID':
      return { ...base, type: 'uuid', length: 36 };
    case 'cds.String': {
      const parsedLen =
        elDef.length !== undefined && elDef.length !== null ? Number(elDef.length) : NaN;
      if (Number.isFinite(parsedLen) && parsedLen > 0) {
        return { ...base, type: 'string', length: parsedLen };
      }
      return { ...base, type: 'string' };
    }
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
      const rawPrecision =
        elDef.precision !== undefined && elDef.precision !== null ? Number(elDef.precision) : 15;
      const precision = Number.isFinite(rawPrecision) && rawPrecision > 0 ? rawPrecision : 15;
      const rawScale =
        elDef.scale !== undefined && elDef.scale !== null ? Number(elDef.scale) : 2;
      const scale = Number.isFinite(rawScale) ? rawScale : 2;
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
        const parsedLen =
          elDef.length !== undefined && elDef.length !== null ? Number(elDef.length) : NaN;
        if (Number.isFinite(parsedLen) && parsedLen > 0) {
          return { ...base, type: 'string', length: parsedLen };
        }
        return { ...base, type: 'string' };
      }
      return null;
  }
}

/**
 * Flatten a structured CSN element (`elDef.elements`) into underscore-separated scalar columns,
 * matching CAP's SQL flattening convention (`address.street` -> `address_street` / `ADDRESS_STREET`).
 */
function flattenStructuredElement(prefix, elDef, overrides = {}) {
  if (!elDef || elDef.virtual || elDef.items || !elDef.elements) return [];
  const rawType = String(elDef.type || '');
  if (rawType === 'cds.Association' || rawType === 'cds.Composition') return [];

  const inherited = {
    key: Boolean(overrides.key || elDef.key),
    localized: Boolean(overrides.localized || elDef.localized),
  };
  const out = [];
  for (const [childName, childDef] of Object.entries(elDef.elements)) {
    if (!childDef || childDef.virtual) continue;
    const flatName = `${prefix}_${childName}`;
    if (childDef.elements && !childDef.items) {
      out.push(...flattenStructuredElement(flatName, childDef, inherited));
    } else {
      const col = mapCsnElement(flatName, childDef, inherited);
      if (col) out.push(col);
    }
  }
  return out;
}

/**
 * Resolve foreign-key scalar columns for a to-one `cds.Association` that declares explicit `keys`
 * (e.g. `author: { type: 'cds.Association', target: 'Authors', keys: [{ ref: ['ID'] }] }` -> `author_ID`).
 */
function mapAssociationForeignKeys(elName, elDef, definitions) {
  if (!elDef || elDef.virtual || String(elDef.type || '') !== 'cds.Association') return [];
  if (elDef.cardinality && elDef.cardinality.max === '*') return [];
  if (!Array.isArray(elDef.keys) || elDef.keys.length === 0) return [];

  const targetDef =
    definitions && elDef.target
      ? definitions[elDef.target] ||
        Object.values(definitions).find(
          (d) =>
            d &&
            (d.name === elDef.target ||
              (typeof d.name === 'string' && d.name.split('.').pop() === elDef.target)),
        )
      : null;

  const out = [];
  for (const keySpec of elDef.keys) {
    if (!keySpec || typeof keySpec !== 'object') continue;
    const refParts = Array.isArray(keySpec.ref)
      ? keySpec.ref.map(String)
      : keySpec.ref
        ? [String(keySpec.ref)]
        : ['ID'];
    const fkName =
      keySpec.$generatedFieldName || `${elName}_${keySpec.as || refParts.join('_')}`;
    const targetEl = targetDef?.elements?.[refParts[0]] || null;
    const syntheticDef = {
      ...(targetEl || {}),
      ...keySpec,
      type: keySpec.type || targetEl?.type || 'cds.String',
      key: Boolean(elDef.key),
    };
    delete syntheticDef.elements;
    delete syntheticDef.items;
    const col = mapCsnElement(fkName, syntheticDef);
    if (col) out.push(col);
  }
  return out;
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

  const pushCol = (col) => {
    if (!col || seen.has(col.name)) return;
    seen.add(col.name);
    columns.push(col);
    if (col.key) {
      keyFields.push(col.name);
    }
  };

  // Pass 1: Direct scalar elements and flattened structured elements
  for (const [elName, elDef] of Object.entries(elements)) {
    if (!elDef || elDef.virtual) continue;
    const rawType = String(elDef.type || '');
    if (
      elDef.elements &&
      !elDef.items &&
      rawType !== 'cds.Association' &&
      rawType !== 'cds.Composition'
    ) {
      for (const col of flattenStructuredElement(elName, elDef)) {
        pushCol(col);
      }
      continue;
    }
    pushCol(mapCsnElement(elName, elDef));
  }

  // Pass 2: Foreign-key scalar fields generated from to-one associations with explicit `keys`
  // (skipped automatically if compiled CSN already emitted the scalar FK element in Pass 1)
  for (const [elName, elDef] of Object.entries(elements)) {
    for (const fkCol of mapAssociationForeignKeys(elName, elDef, options.definitions)) {
      pushCol(fkCol);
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
    const tbl = csnEntityToAbapTable(fqName, def, { definitions: defs });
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
