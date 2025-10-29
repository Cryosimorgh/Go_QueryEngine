package dbquery

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// DataType represents the supported data types
type DataType string

const (
	DataTypeString   DataType = "string"
	DataTypeInteger  DataType = "integer"
	DataTypeFloat    DataType = "float"
	DataTypeBoolean  DataType = "boolean"
	DataTypeDate     DataType = "date"
	DataTypeDateTime DataType = "datetime"
	DataTypeJSON     DataType = "json"
	DataTypeBinary   DataType = "binary"
	DataTypeUUID     DataType = "uuid"
)

// DatabaseType represents the supported database types
type DatabaseType string

const (
	DatabaseTypePostgreSQL DatabaseType = "postgresql"
	DatabaseTypeMySQL      DatabaseType = "mysql"
	DatabaseTypeSQLite     DatabaseType = "sqlite"
	DatabaseTypeMSSQL      DatabaseType = "mssql"
	DatabaseTypeOracle     DatabaseType = "oracle"
	DatabaseTypeRedis      DatabaseType = "redis"
)

// QueryType represents the supported query types
type QueryType string

const (
	QueryTypeSelect QueryType = "SELECT"
	QueryTypeInsert QueryType = "INSERT"
	QueryTypeUpdate QueryType = "UPDATE"
	QueryTypeDelete QueryType = "DELETE"
	QueryTypeCreate QueryType = "CREATE"
	QueryTypeDrop   QueryType = "DROP"
	QueryTypeAlter  QueryType = "ALTER"
)

// JoinType represents the types of JOIN operations
type JoinType string

const (
	JoinTypeInner JoinType = "INNER"
	JoinTypeLeft  JoinType = "LEFT"
	JoinTypeRight JoinType = "RIGHT"
	JoinTypeFull  JoinType = "FULL"
	JoinTypeCross JoinType = "CROSS"
)

// JoinInfo contains information about table joins
type JoinInfo struct {
	Type  JoinType `json:"type"`
	Table string   `json:"table"`
	On    string   `json:"on"`
}

// DatabaseAgnosticQueryHandler handles database-agnostic query building and sanitization
type DatabaseAgnosticQueryHandler struct {
	dbType        DatabaseType
	paramStyle    string
	reservedWords []string
}

// NewDatabaseAgnosticQueryHandler creates a new query handler for the specified database type
func NewDatabaseAgnosticQueryHandler(dbType DatabaseType) *DatabaseAgnosticQueryHandler {
	handler := &DatabaseAgnosticQueryHandler{
		dbType: dbType,
	}
	handler.paramStyle = handler.getParamStyle()
	handler.reservedWords = handler.getReservedWords()
	return handler
}

// getParamStyle returns the parameter style for the current database type
func (h *DatabaseAgnosticQueryHandler) getParamStyle() string {
	paramStyles := map[DatabaseType]string{
		DatabaseTypePostgreSQL: "$%d",
		DatabaseTypeMySQL:      "?",
		DatabaseTypeSQLite:     "?",
		DatabaseTypeMSSQL:      "@p%d",
		DatabaseTypeOracle:     ":%d",
		DatabaseTypeRedis:      "?",
	}
	return paramStyles[h.dbType]
}

// getReservedWords returns a list of reserved words for the current database type
func (h *DatabaseAgnosticQueryHandler) getReservedWords() []string {
	// This is a simplified list - in a real implementation,
	// you'd want a more comprehensive list for each database
	commonReserved := []string{
		"SELECT", "FROM", "WHERE", "INSERT", "UPDATE", "DELETE",
		"CREATE", "DROP", "ALTER", "TABLE", "INDEX", "VIEW",
		"JOIN", "INNER", "OUTER", "LEFT", "RIGHT", "UNION",
		"AND", "OR", "NOT", "NULL", "TRUE", "FALSE",
	}

	dbSpecific := map[DatabaseType][]string{
		DatabaseTypePostgreSQL: {"WITH", "RECURSIVE", "ILIKE"},
		DatabaseTypeMySQL:      {"LIMIT", "OFFSET", "REGEXP"},
		DatabaseTypeSQLite:     {"GLOB", "LIMIT"},
		DatabaseTypeMSSQL:      {"TOP", "FOR", "XML"},
		DatabaseTypeOracle:     {"CONNECT", "BY", "START", "PRIOR"},
		DatabaseTypeRedis:      {"GET", "SET", "DEL", "EXISTS", "KEYS", "SCAN", "HGET", "HSET", "HDEL", "SADD", "SREM"},
	}

	if specific, ok := dbSpecific[h.dbType]; ok {
		return append(commonReserved, specific...)
	}
	return commonReserved
}

// SanitizeUserInput sanitizes user input to prevent injection attacks
func (h *DatabaseAgnosticQueryHandler) SanitizeUserInput(input any) any {
	if input == nil {
		return nil
	}

	switch v := input.(type) {
	case string:
		// Remove potential SQL injection patterns
		sanitized := regexp.MustCompile(`([';\\])`).ReplaceAllString(v, "")
		sanitized = regexp.MustCompile(`/--`).ReplaceAllString(sanitized, "")
		// Remove SQL comments
		sanitized = regexp.MustCompile(`--.*$`).ReplaceAllString(sanitized, "")
		sanitized = regexp.MustCompile(`/\*.*?\*/`).ReplaceAllString(sanitized, "")
		return sanitized

	case []any:
		result := make([]any, len(v))
		for i, item := range v {
			result[i] = h.SanitizeUserInput(item)
		}
		return result

	case map[string]any:
		result := make(map[string]any)
		for key, value := range v {
			result[key] = h.SanitizeUserInput(value)
		}
		return result

	default:
		return input
	}
}

// ValidateAndStandardizeData validates and standardizes data according to the expected type
func (h *DatabaseAgnosticQueryHandler) ValidateAndStandardizeData(data any, expectedType DataType) (any, error) {
	if data == nil {
		return nil, fmt.Errorf("data was nil")
	}

	switch expectedType {
	case DataTypeString:
		return fmt.Sprintf("%v", data), nil

	case DataTypeInteger:
		switch v := data.(type) {
		case int:
			return v, nil
		case float64:
			return int(v), nil
		case string:
			return strconv.Atoi(v)
		default:
			return 0, fmt.Errorf("cannot convert %T to integer", data)
		}

	case DataTypeFloat:
		switch v := data.(type) {
		case float64:
			return v, nil
		case int:
			return float64(v), nil
		case string:
			return strconv.ParseFloat(v, 64)
		default:
			return 0.0, fmt.Errorf("cannot convert %T to float", data)
		}

	case DataTypeBoolean:
		switch v := data.(type) {
		case bool:
			return v, nil
		case string:
			lower := strings.ToLower(v)
			return lower == "true" || lower == "1" || lower == "yes" || lower == "y" || lower == "t", nil
		case int:
			return v != 0, nil
		case float64:
			return v != 0, nil
		default:
			return false, fmt.Errorf("cannot convert %T to boolean", data)
		}

	case DataTypeDate:
		switch v := data.(type) {
		case time.Time:
			return v, nil
		case string:
			return time.Parse("2006-01-02", v)
		default:
			return time.Time{}, fmt.Errorf("cannot convert %T to date", data)
		}

	case DataTypeDateTime:
		switch v := data.(type) {
		case time.Time:
			return v, nil
		case string:
			return time.Parse("2006-01-02 15:04:05", v)
		default:
			return time.Time{}, fmt.Errorf("cannot convert %T to datetime", data)
		}

	case DataTypeJSON:
		switch v := data.(type) {
		case string:
			var result any
			err := json.Unmarshal([]byte(v), &result)
			return result, err
		default:
			return v, nil
		}

	case DataTypeUUID:
		switch v := data.(type) {
		case string:
			// Basic UUID validation
			uuidPattern := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
			if uuidPattern.MatchString(v) {
				return strings.ToLower(v), nil
			}
			return "", fmt.Errorf("invalid UUID format: %s", v)
		default:
			return "", fmt.Errorf("cannot convert %T to UUID", data)
		}

	case DataTypeBinary:
		switch v := data.(type) {
		case []byte:
			return v, nil
		case string:
			return []byte(v), nil
		default:
			return nil, fmt.Errorf("cannot convert %T to binary", data)
		}

	default:
		return data, nil
	}
}

// ValidateTableName validates a table name to prevent injection
func (h *DatabaseAgnosticQueryHandler) ValidateTableName(tableName string) (string, error) {
	if tableName == "" {
		return "", fmt.Errorf("table name cannot be empty")
	}

	// Only allow alphanumeric characters and underscores
	if !regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`).MatchString(tableName) {
		return "", fmt.Errorf("invalid table name: %s", tableName)
	}

	// Check if it's a reserved word
	for _, word := range h.reservedWords {
		if strings.ToUpper(tableName) == word {
			return "", fmt.Errorf("table name cannot be a reserved word: %s", tableName)
		}
	}

	return tableName, nil
}

// ValidateColumnName validates a column name to prevent injection
func (h *DatabaseAgnosticQueryHandler) ValidateColumnName(columnName string) (string, error) {
	if columnName == "" {
		return "", fmt.Errorf("column name cannot be empty")
	}

	// Only allow alphanumeric characters and underscores
	if !regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`).MatchString(columnName) {
		return "", fmt.Errorf("invalid column name: %s", columnName)
	}

	return columnName, nil
}

// BuildSelectQuery builds a SELECT query with proper sanitization
func (h *DatabaseAgnosticQueryHandler) BuildSelectQuery(options SelectOptions) (string, []any, error) {
	if h.dbType == DatabaseTypeRedis {
		return "", nil, fmt.Errorf("BuildSelectQuery is not supported for Redis. Redis is a key-value store and does not use SQL queries. Use commands like GET, HGETALL, or SMEMBERS instead")
	}

	tableName, err := h.ValidateTableName(options.Table)
	if err != nil {
		return "", nil, err
	}

	var queryBuilder strings.Builder
	var params []any
	paramIndex := 1

	// Build SELECT part
	if len(options.Columns) > 0 {
		validatedColumns := make([]string, len(options.Columns))
		for i, col := range options.Columns {
			validatedCol, err := h.ValidateColumnName(col)
			if err != nil {
				return "", nil, err
			}
			validatedColumns[i] = validatedCol
		}
		queryBuilder.WriteString("SELECT " + strings.Join(validatedColumns, ", "))
	} else {
		queryBuilder.WriteString("SELECT *")
	}

	queryBuilder.WriteString(" FROM " + tableName)

	// Build JOIN part
	if len(options.Joins) > 0 {
		for _, join := range options.Joins {
			joinTable, err := h.ValidateTableName(join.Table)
			if err != nil {
				return "", nil, err
			}

			// Validate columns in ON condition
			onCondition := regexp.MustCompile(`([a-zA-Z_][a-zA-Z0-9_]*)\.([a-zA-Z_][a-zA-Z0-9_]*)`).
				ReplaceAllStringFunc(join.On, func(match string) string {
					parts := strings.Split(match, ".")
					if len(parts) == 2 {
						table, _ := h.ValidateTableName(parts[0])
						column, _ := h.ValidateColumnName(parts[1])
						return table + "." + column
					}
					return match
				})

			queryBuilder.WriteString(fmt.Sprintf(" %s JOIN %s ON %s", join.Type, joinTable, onCondition))
		}
	}

	// Build WHERE part
	if len(options.Where) > 0 {
		var whereClauses []string
		for column, value := range options.Where {
			validatedColumn, err := h.ValidateColumnName(column)
			if err != nil {
				return "", nil, err
			}
			sanitizedValue := h.SanitizeUserInput(value)
			whereClauses = append(whereClauses, fmt.Sprintf("%s = %s", validatedColumn, h.formatParam(paramIndex)))
			params = append(params, sanitizedValue)
			paramIndex++
		}
		queryBuilder.WriteString(" WHERE " + strings.Join(whereClauses, " AND "))
	}

	// Build ORDER BY part
	if len(options.OrderBy) > 0 {
		var validatedOrder []string
		for _, order := range options.OrderBy {
			parts := strings.Fields(order)
			if len(parts) == 0 {
				continue
			}
			column, err := h.ValidateColumnName(parts[0])
			if err != nil {
				return "", nil, err
			}
			direction := "ASC"
			if len(parts) > 1 && strings.ToUpper(parts[1]) == "DESC" {
				direction = "DESC"
			}
			validatedOrder = append(validatedOrder, fmt.Sprintf("%s %s", column, direction))
		}
		queryBuilder.WriteString(" ORDER BY " + strings.Join(validatedOrder, ", "))
	}

	// Build LIMIT and OFFSET part
	if options.Limit != nil {
		switch h.dbType {
		case DatabaseTypePostgreSQL, DatabaseTypeSQLite:
			queryBuilder.WriteString(fmt.Sprintf(" LIMIT %s", h.formatParam(paramIndex)))
			params = append(params, *options.Limit)
			paramIndex++

			if options.Offset != nil {
				queryBuilder.WriteString(fmt.Sprintf(" OFFSET %s", h.formatParam(paramIndex)))
				params = append(params, *options.Offset)
			}

		case DatabaseTypeMySQL:
			queryBuilder.WriteString(fmt.Sprintf(" LIMIT %s", h.formatParam(paramIndex)))
			if options.Offset != nil {
				params = append(params, *options.Offset)
				paramIndex++
			}
			params = append(params, *options.Limit)

		case DatabaseTypeMSSQL:
			// MSSQL uses TOP for LIMIT
			query := queryBuilder.String()
			queryBuilder.Reset()
			selectPart := strings.Index(query, "SELECT ")
			if selectPart != -1 {
				fromPart := strings.Index(query, " FROM ")
				if fromPart != -1 {
					queryBuilder.WriteString(query[:selectPart+7])
					queryBuilder.WriteString(fmt.Sprintf(" TOP %s", h.formatParam(paramIndex)))
					queryBuilder.WriteString(query[selectPart+7 : fromPart])
					queryBuilder.WriteString(query[fromPart:])
				}
			}
			params = append(params, *options.Limit)
			paramIndex++

			if options.Offset != nil {
				// MSSQL uses OFFSET FETCH for pagination
				queryBuilder.WriteString(fmt.Sprintf(" OFFSET %s ROWS FETCH NEXT %s ROWS ONLY",
					h.formatParam(paramIndex), h.formatParam(paramIndex+1)))
				params = append(params, *options.Offset, *options.Limit)
			}
		}
	}

	return queryBuilder.String(), params, nil
}

// BuildInsertQuery builds an INSERT query with proper sanitization
func (h *DatabaseAgnosticQueryHandler) BuildInsertQuery(options InsertOptions) (string, []any, error) {
	if h.dbType == DatabaseTypeRedis {
		return "", nil, fmt.Errorf("BuildSelectQuery is not supported for Redis. Redis is a key-value store and does not use SQL queries. Use commands like GET, HGETALL, or SMEMBERS instead")
	}
	tableName, err := h.ValidateTableName(options.Table)
	if err != nil {
		return "", nil, err
	}

	if len(options.Data) == 0 {
		return "", nil, fmt.Errorf("no data provided for INSERT")
	}

	var columns []string
	var placeholders []string
	var params []any
	paramIndex := 1

	for column, value := range options.Data {
		validatedColumn, err := h.ValidateColumnName(column)
		if err != nil {
			return "", nil, err
		}
		columns = append(columns, validatedColumn)
		placeholders = append(placeholders, h.formatParam(paramIndex))
		sanitizedValue := h.SanitizeUserInput(value)
		params = append(params, sanitizedValue)
		paramIndex++
	}

	var queryBuilder strings.Builder
	queryBuilder.WriteString(fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s)",
		tableName,
		strings.Join(columns, ", "),
		strings.Join(placeholders, ", ")))

	// Add RETURNING clause for databases that support it
	if len(options.Returning) > 0 && (h.dbType == DatabaseTypePostgreSQL || h.dbType == DatabaseTypeSQLite) {
		validatedReturning := make([]string, len(options.Returning))
		for i, col := range options.Returning {
			validatedCol, err := h.ValidateColumnName(col)
			if err != nil {
				return "", nil, err
			}
			validatedReturning[i] = validatedCol
		}
		queryBuilder.WriteString(" RETURNING " + strings.Join(validatedReturning, ", "))
	}

	return queryBuilder.String(), params, nil
}

// BuildUpdateQuery builds an UPDATE query with proper sanitization
func (h *DatabaseAgnosticQueryHandler) BuildUpdateQuery(options UpdateOptions) (string, []any, error) {
	if h.dbType == DatabaseTypeRedis {
		return "", nil, fmt.Errorf("BuildSelectQuery is not supported for Redis. Redis is a key-value store and does not use SQL queries. Use commands like GET, HGETALL, or SMEMBERS instead")
	}
	tableName, err := h.ValidateTableName(options.Table)
	if err != nil {
		return "", nil, err
	}

	if len(options.Data) == 0 {
		return "", nil, fmt.Errorf("no data provided for UPDATE")
	}

	if len(options.Where) == 0 {
		return "", nil, fmt.Errorf("UPDATE requires WHERE conditions for safety")
	}

	var setClauses []string
	var whereClauses []string
	var params []any
	paramIndex := 1

	// Build SET part
	for column, value := range options.Data {
		validatedColumn, err := h.ValidateColumnName(column)
		if err != nil {
			return "", nil, err
		}
		setClauses = append(setClauses, fmt.Sprintf("%s = %s", validatedColumn, h.formatParam(paramIndex)))
		sanitizedValue := h.SanitizeUserInput(value)
		params = append(params, sanitizedValue)
		paramIndex++
	}

	// Build WHERE part
	for column, value := range options.Where {
		validatedColumn, err := h.ValidateColumnName(column)
		if err != nil {
			return "", nil, err
		}
		whereClauses = append(whereClauses, fmt.Sprintf("%s = %s", validatedColumn, h.formatParam(paramIndex)))
		sanitizedValue := h.SanitizeUserInput(value)
		params = append(params, sanitizedValue)
		paramIndex++
	}

	var queryBuilder strings.Builder
	queryBuilder.WriteString(fmt.Sprintf("UPDATE %s SET %s WHERE %s",
		tableName,
		strings.Join(setClauses, ", "),
		strings.Join(whereClauses, " AND ")))

	// Add RETURNING clause for databases that support it
	if len(options.Returning) > 0 && (h.dbType == DatabaseTypePostgreSQL || h.dbType == DatabaseTypeSQLite) {
		validatedReturning := make([]string, len(options.Returning))
		for i, col := range options.Returning {
			validatedCol, err := h.ValidateColumnName(col)
			if err != nil {
				return "", nil, err
			}
			validatedReturning[i] = validatedCol
		}
		queryBuilder.WriteString(" RETURNING " + strings.Join(validatedReturning, ", "))
	}

	return queryBuilder.String(), params, nil
}

// BuildDeleteQuery builds a DELETE query with proper sanitization
func (h *DatabaseAgnosticQueryHandler) BuildDeleteQuery(options DeleteOptions) (string, []any, error) {
	if h.dbType == DatabaseTypeRedis {
		return "", nil, fmt.Errorf("BuildSelectQuery is not supported for Redis. Redis is a key-value store and does not use SQL queries. Use commands like GET, HGETALL, or SMEMBERS instead")
	}

	tableName, err := h.ValidateTableName(options.Table)
	if err != nil {
		return "", nil, err
	}

	if len(options.Where) == 0 {
		return "", nil, fmt.Errorf("DELETE requires WHERE conditions for safety")
	}

	var whereClauses []string
	var params []any
	paramIndex := 1

	// Build WHERE part
	for column, value := range options.Where {
		validatedColumn, err := h.ValidateColumnName(column)
		if err != nil {
			return "", nil, err
		}
		whereClauses = append(whereClauses, fmt.Sprintf("%s = %s", validatedColumn, h.formatParam(paramIndex)))
		sanitizedValue := h.SanitizeUserInput(value)
		params = append(params, sanitizedValue)
		paramIndex++
	}

	var queryBuilder strings.Builder
	queryBuilder.WriteString(fmt.Sprintf("DELETE FROM %s WHERE %s",
		tableName,
		strings.Join(whereClauses, " AND ")))

	// Add RETURNING clause for databases that support it
	if len(options.Returning) > 0 && (h.dbType == DatabaseTypePostgreSQL || h.dbType == DatabaseTypeSQLite) {
		validatedReturning := make([]string, len(options.Returning))
		for i, col := range options.Returning {
			validatedCol, err := h.ValidateColumnName(col)
			if err != nil {
				return "", nil, err
			}
			validatedReturning[i] = validatedCol
		}
		queryBuilder.WriteString(" RETURNING " + strings.Join(validatedReturning, ", "))
	}

	return queryBuilder.String(), params, nil
}

// PrepareQueryFromRequest prepares a query from a user request
func (h *DatabaseAgnosticQueryHandler) PrepareQueryFromRequest(request map[string]any) (string, []any, error) {
	// Sanitize the entire request first
	sanitizedRequest := h.SanitizeUserInput(request).(map[string]any)

	// Extract query type
	queryTypeStr, ok := sanitizedRequest["type"].(string)
	if !ok {
		return "", nil, fmt.Errorf("query type is required")
	}
	queryType := QueryType(strings.ToUpper(queryTypeStr))

	// Extract table name
	tableName, ok := sanitizedRequest["table"].(string)
	if !ok {
		return "", nil, fmt.Errorf("table name is required")
	}

	// Build the appropriate query based on type
	switch queryType {
	case QueryTypeSelect:
		return h.buildSelectFromRequest(sanitizedRequest, tableName)
	case QueryTypeInsert:
		return h.buildInsertFromRequest(sanitizedRequest, tableName)
	case QueryTypeUpdate:
		return h.buildUpdateFromRequest(sanitizedRequest, tableName)
	case QueryTypeDelete:
		return h.buildDeleteFromRequest(sanitizedRequest, tableName)
	default:
		return "", nil, fmt.Errorf("unsupported query type: %s", queryType)
	}
}

// buildSelectFromRequest builds a SELECT query from a request
func (h *DatabaseAgnosticQueryHandler) buildSelectFromRequest(request map[string]any, tableName string) (string, []any, error) {
	options := SelectOptions{
		Table: tableName,
	}

	if columns, ok := request["columns"].([]any); ok {
		for _, col := range columns {
			if str, ok := col.(string); ok {
				options.Columns = append(options.Columns, str)
			}
		}
	}

	if where, ok := request["where"].(map[string]any); ok {
		options.Where = where
	}

	if joins, ok := request["joins"].([]any); ok {
		for _, join := range joins {
			if joinMap, ok := join.(map[string]any); ok {
				joinInfo := JoinInfo{
					Type: JoinTypeInner,
				}
				if joinType, ok := joinMap["type"].(string); ok {
					joinInfo.Type = JoinType(strings.ToUpper(joinType))
				}
				if table, ok := joinMap["table"].(string); ok {
					joinInfo.Table = table
				}
				if on, ok := joinMap["on"].(string); ok {
					joinInfo.On = on
				}
				options.Joins = append(options.Joins, joinInfo)
			}
		}
	}

	if orderBy, ok := request["order_by"].([]any); ok {
		for _, order := range orderBy {
			if str, ok := order.(string); ok {
				options.OrderBy = append(options.OrderBy, str)
			}
		}
	}

	if limit, ok := request["limit"].(float64); ok {
		limitInt := int(limit)
		options.Limit = &limitInt
	}

	if offset, ok := request["offset"].(float64); ok {
		offsetInt := int(offset)
		options.Offset = &offsetInt
	}

	return h.BuildSelectQuery(options)
}

// buildInsertFromRequest builds an INSERT query from a request
func (h *DatabaseAgnosticQueryHandler) buildInsertFromRequest(request map[string]any, tableName string) (string, []any, error) {
	options := InsertOptions{
		Table: tableName,
	}

	if data, ok := request["data"].(map[string]any); ok {
		options.Data = data
	} else {
		return "", nil, fmt.Errorf("INSERT requires data")
	}

	if returning, ok := request["returning"].([]any); ok {
		for _, col := range returning {
			if str, ok := col.(string); ok {
				options.Returning = append(options.Returning, str)
			}
		}
	}

	return h.BuildInsertQuery(options)
}

// buildUpdateFromRequest builds an UPDATE query from a request
func (h *DatabaseAgnosticQueryHandler) buildUpdateFromRequest(request map[string]any, tableName string) (string, []any, error) {
	options := UpdateOptions{
		Table: tableName,
	}

	if data, ok := request["data"].(map[string]any); ok {
		options.Data = data
	} else {
		return "", nil, fmt.Errorf("UPDATE requires data")
	}

	if where, ok := request["where"].(map[string]any); ok {
		options.Where = where
	} else {
		return "", nil, fmt.Errorf("UPDATE requires WHERE conditions")
	}

	if returning, ok := request["returning"].([]any); ok {
		for _, col := range returning {
			if str, ok := col.(string); ok {
				options.Returning = append(options.Returning, str)
			}
		}
	}

	return h.BuildUpdateQuery(options)
}

// buildDeleteFromRequest builds a DELETE query from a request
func (h *DatabaseAgnosticQueryHandler) buildDeleteFromRequest(request map[string]any, tableName string) (string, []any, error) {
	options := DeleteOptions{
		Table: tableName,
	}

	if where, ok := request["where"].(map[string]any); ok {
		options.Where = where
	} else {
		return "", nil, fmt.Errorf("DELETE requires WHERE conditions")
	}

	if returning, ok := request["returning"].([]any); ok {
		for _, col := range returning {
			if str, ok := col.(string); ok {
				options.Returning = append(options.Returning, str)
			}
		}
	}

	return h.BuildDeleteQuery(options)
}

// FormatDBResponse formats and standardizes database response data
func (h *DatabaseAgnosticQueryHandler) FormatDBResponse(response any, expectedSchema map[string]DataType) ([]map[string]any, error) {
	if response == nil {
		return nil, nil
	}

	var formattedData []map[string]any

	// Handle different response formats based on database type
	switch h.dbType {
	case DatabaseTypeRedis:
		// Redis clients often return structured data (e.g., from HGETALL) as a map or slice.
		// We handle the most common cases here.
		switch v := response.(type) {
		case []map[string]any:
			// A slice of maps, e.g., from a custom Redis query
			formattedData = v
		case map[string]any:
			// A single map, e.g., from HGETALL
			formattedData = []map[string]any{v}
		default:
			// Fallback: try to marshal to JSON and unmarshal to a consistent format.
			// This is useful if the Redis client returns a custom struct or other type.
			dataBytes, err := json.Marshal(response)
			if err != nil {
				return nil, fmt.Errorf("failed to marshal Redis response to JSON: %w", err)
			}

			// Try unmarshaling as a list of objects first
			if err := json.Unmarshal(dataBytes, &formattedData); err != nil {
				// If that fails, try unmarshaling as a single object
				var singleObject map[string]any
				if err := json.Unmarshal(dataBytes, &singleObject); err != nil {
					return nil, fmt.Errorf("failed to unmarshal Redis response from JSON: %w", err)
				}
				formattedData = []map[string]any{singleObject}
			}
		}
	default:
		// SQL databases typically return *sql.Rows or similar
		switch v := response.(type) {
		case []map[string]any:
			formattedData = v
		case map[string]any:
			formattedData = []map[string]any{v}
		case *sql.Rows:
			// Convert sql.Rows to slice of maps
			columns, err := v.Columns()
			if err != nil {
				return nil, err
			}

			for v.Next() {
				values := make([]any, len(columns))
				valuePtrs := make([]any, len(columns))
				for i := range columns {
					valuePtrs[i] = &values[i]
				}

				if err := v.Scan(valuePtrs...); err != nil {
					return nil, err
				}

				entry := make(map[string]any)
				for i, col := range columns {
					val := values[i]
					b, ok := val.([]byte)
					if ok {
						entry[col] = string(b)
					} else {
						entry[col] = val
					}
				}
				formattedData = append(formattedData, entry)
			}
		default:
			// Try to convert to a map
			dataBytes, err := json.Marshal(response)
			if err != nil {
				return nil, err
			}
			var result []map[string]any
			if err := json.Unmarshal(dataBytes, &result); err != nil {
				// Try single map
				var single map[string]any
				if err := json.Unmarshal(dataBytes, &single); err != nil {
					return nil, err
				}
				formattedData = []map[string]any{single}
			} else {
				formattedData = result
			}
		}
	}

	// Apply data type validation and standardization if schema is provided
	if expectedSchema != nil {
		for i, row := range formattedData {
			for column, dataType := range expectedSchema {
				if value, ok := row[column]; ok {
					if standardized, err := h.ValidateAndStandardizeData(value, dataType); err == nil {
						formattedData[i][column] = standardized
					}
					// Keep original value if validation fails
				}
			}
		}
	}

	return formattedData, nil
}

// formatParam formats a parameter placeholder based on the database type
func (h *DatabaseAgnosticQueryHandler) formatParam(index int) string {
	switch h.dbType {
	case DatabaseTypePostgreSQL:
		return fmt.Sprintf(h.paramStyle, index)
	case DatabaseTypeMSSQL:
		return fmt.Sprintf(h.paramStyle, index)
	case DatabaseTypeOracle:
		return fmt.Sprintf(h.paramStyle, index)
	default:
		return h.paramStyle
	}
}

// Options structs for different query types
type SelectOptions struct {
	Table   string         `json:"table"`
	Columns []string       `json:"columns"`
	Where   map[string]any `json:"where"`
	Joins   []JoinInfo     `json:"joins"`
	OrderBy []string       `json:"order_by"`
	Limit   *int           `json:"limit"`
	Offset  *int           `json:"offset"`
}

type InsertOptions struct {
	Table     string         `json:"table"`
	Data      map[string]any `json:"data"`
	Returning []string       `json:"returning"`
}

type UpdateOptions struct {
	Table     string         `json:"table"`
	Data      map[string]any `json:"data"`
	Where     map[string]any `json:"where"`
	Returning []string       `json:"returning"`
}

type DeleteOptions struct {
	Table     string         `json:"table"`
	Where     map[string]any `json:"where"`
	Returning []string       `json:"returning"`
}
