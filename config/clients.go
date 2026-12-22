package config

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/chain305/chainsaw-core/pgstore"
)

var (
	// ErrClientCredentialExists indicates the client_id already exists.
	ErrClientCredentialExists = errors.New("client credential already exists")
	// ErrClientCredentialNotFound indicates the requested client_id is missing.
	ErrClientCredentialNotFound = errors.New("client credential not found")
	// ErrInvalidClientCredential indicates the provided payload is invalid.
	ErrInvalidClientCredential = errors.New("invalid client credential")
)

var clientIDPattern = regexp.MustCompile(`^[a-z][a-z0-9-_]{2,31}$`)

// ValidClientTypes defines the allowed client_type values. Every type but
// "service-token" is personal: removing the creator from the org, or
// disabling their account, disables it (DisableMemberPersonalClients);
// service tokens survive.
var ValidClientTypes = map[string]bool{
	"end-user":      true,
	"service-token": true,
	"ai-agent":      true,
	// developer: a person's laptop credential (chainsaw install).
	"developer": true,
}

// ClientCredential represents metadata about a repository client credential.
type ClientCredential struct {
	OrgID                  string     `json:"org_id"`
	ID                     string     `json:"client_id"`
	Name                   string     `json:"name,omitempty"`
	ClientType             string     `json:"client_type"`
	CreatedBy              string     `json:"created_by_user_id,omitempty"`
	Enabled                bool       `json:"enabled"`
	Expiry                 *time.Time `json:"expiry,omitempty"`
	AuthorizedRepositories []string   `json:"authorized_repositories,omitempty"`
	// AllRepositories is the only way a client reaches every repository.
	// An empty AuthorizedRepositories with it false reaches none.
	AllRepositories bool       `json:"all_repositories"`
	MintedByKeyID   string     `json:"minted_by_key_id,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
	DisabledAt      *time.Time `json:"disabled_at,omitempty"`
}

// ClientCredentialSecret exposes secret hashes for runtime validation.
type ClientCredentialSecret struct {
	ClientCredential
	SecretHash string
}

// ListClientCredentials returns configured client credentials for an org.
// When orgID is empty, all credentials are returned.
func ListClientCredentials(store *pgstore.Store, orgID string) ([]ClientCredential, error) {
	if store == nil {
		return nil, errors.New("database store is required")
	}
	orgID = strings.TrimSpace(orgID)
	query := `SELECT org_id, client_id, name, client_type, created_by_user_id, enabled, expiry_date, authorized_repositories, all_repositories, minted_by_key_id, created_at, disabled_at
		FROM client_credentials`
	args := []any{}
	if orgID != "" {
		query += ` WHERE org_id=?`
		args = append(args, orgID)
	}
	query += ` ORDER BY client_id`
	rows, err := store.DB().Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var creds []ClientCredential
	for rows.Next() {
		record, _, err := scanClientCredential(rows, false)
		if err != nil {
			return nil, err
		}
		creds = append(creds, record)
	}
	return creds, rows.Err()
}

// ListClientCredentialSecrets returns client credentials including hashed secrets.
// When orgID is empty, all credentials are returned.
func ListClientCredentialSecrets(store *pgstore.Store, orgID string) ([]ClientCredentialSecret, error) {
	if store == nil {
		return nil, errors.New("database store is required")
	}
	orgID = strings.TrimSpace(orgID)
	query := `SELECT org_id, client_id, name, client_type, created_by_user_id, secret_hash, enabled, expiry_date, authorized_repositories, all_repositories, minted_by_key_id, created_at, disabled_at
		FROM client_credentials`
	args := []any{}
	if orgID != "" {
		query += ` WHERE org_id=?`
		args = append(args, orgID)
	}
	// ORDER BY client_id, org_id: stable tiebreaker for the (rare) case
	// where two orgs minted the same client_id. Pre-fix this iteration
	// order was undefined and the in-memory cache silently reattributed
	// one org's row to the other's slot (production incident 2026-05-19).
	// The cache is now composite-keyed (see clientRegistry) so the
	// tiebreaker is no longer load-bearing for correctness — but
	// deterministic load order keeps legacy first-match-by-clientID
	// lookups stable across restarts.
	query += ` ORDER BY client_id, org_id`
	rows, err := store.DB().Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var records []ClientCredentialSecret
	for rows.Next() {
		meta, hash, err := scanClientCredential(rows, true)
		if err != nil {
			return nil, err
		}
		records = append(records, ClientCredentialSecret{
			ClientCredential: meta,
			SecretHash:       hash,
		})
	}
	return records, rows.Err()
}

// NewClientCredential is the input to CreateClientCredential.
// AllRepositories must be set to reach every repository; an empty
// AuthorizedRepositories never means "all".
type NewClientCredential struct {
	OrgID                  string
	CreatedBy              string
	MintedByKeyID          string // the calling API key, "" for a session
	ID                     string
	Name                   string
	ClientType             string
	Expiry                 *time.Time
	AllRepositories        bool
	AuthorizedRepositories []string
	// AuditTx, when set, runs inside the insert's transaction after the
	// row is written; an error rolls the credential back. The caller writes
	// its audit row here so a failed audit write refuses the credential.
	AuditTx func(tx *sql.Tx, clientID string) error
}

// errNoRepositories refuses a scope that reaches nothing: name at least one
// repository, or ask for "all" explicitly.
var errNoRepositories = fmt.Errorf("%w: authorized_repositories must name at least one repository, or be \"all\"", ErrInvalidClientCredential)

// CreateClientCredential inserts a new credential and returns the generated secret.
func CreateClientCredential(store *pgstore.Store, in NewClientCredential) (ClientCredential, string, error) {
	if store == nil {
		return ClientCredential{}, "", errors.New("database store is required")
	}
	orgID, createdBy, id, name, clientType, expiry := in.OrgID, in.CreatedBy, in.ID, in.Name, in.ClientType, in.Expiry
	orgID = strings.TrimSpace(orgID)
	if orgID == "" {
		return ClientCredential{}, "", fmt.Errorf("%w: org_id is required", ErrInvalidClientCredential)
	}
	clientID := normalizeClientID(id)
	if err := validateClientID(clientID); err != nil {
		return ClientCredential{}, "", err
	}
	clientType = strings.TrimSpace(clientType)
	if clientType == "" {
		clientType = "end-user"
	}
	if !ValidClientTypes[clientType] {
		return ClientCredential{}, "", fmt.Errorf("%w: invalid client_type %q, must be one of: end-user, service-token, ai-agent, developer", ErrInvalidClientCredential, clientType)
	}
	all, reposJSON, err := repositoryScope(in.AllRepositories, in.AuthorizedRepositories)
	if err != nil {
		return ClientCredential{}, "", err
	}
	secret, err := generateRandomPassword()
	if err != nil {
		return ClientCredential{}, "", err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(secret), bcrypt.DefaultCost)
	if err != nil {
		return ClientCredential{}, "", fmt.Errorf("hash client secret: %w", err)
	}
	err = store.WithTx(context.Background(), func(tx *sql.Tx) error {
		var exists bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM client_credentials WHERE org_id=? AND client_id=?)`, orgID, clientID).
			Scan(&exists); err != nil {
			return err
		}
		if exists {
			return fmt.Errorf("%w: %s", ErrClientCredentialExists, clientID)
		}
		_, err := tx.Exec(`INSERT INTO client_credentials(org_id, client_id, secret_hash, enabled, name, created_by_user_id, client_type, expiry_date, authorized_repositories, all_repositories, minted_by_key_id)
			VALUES(?,?,?,?,?,?,?,?,?,?,?)`, orgID, clientID, string(hash), 1, strings.TrimSpace(name), strings.TrimSpace(createdBy), clientType, nullableTime(expiry), reposJSON, all, nullableString(in.MintedByKeyID))
		if err != nil || in.AuditTx == nil {
			return err
		}
		return in.AuditTx(tx, clientID)
	})
	if err != nil {
		return ClientCredential{}, "", err
	}
	meta, err := fetchClientCredential(store.DB(), orgID, clientID)
	if err != nil {
		return ClientCredential{}, "", err
	}
	return meta, secret, nil
}

// SetClientCredentialEnabled toggles the enabled flag for a credential.
func SetClientCredentialEnabled(store *pgstore.Store, orgID, id string, enabled bool) (ClientCredential, error) {
	if store == nil {
		return ClientCredential{}, errors.New("database store is required")
	}
	orgID = strings.TrimSpace(orgID)
	if orgID == "" {
		return ClientCredential{}, fmt.Errorf("%w: org_id is required", ErrInvalidClientCredential)
	}
	clientID := normalizeClientID(id)
	if clientID == "" {
		return ClientCredential{}, fmt.Errorf("%w: client_id is required", ErrInvalidClientCredential)
	}
	err := store.WithTx(context.Background(), func(tx *sql.Tx) error {
		var disabledAt any
		if enabled {
			disabledAt = nil
		} else {
			disabledAt = time.Now().UTC()
		}
		res, err := tx.Exec(`UPDATE client_credentials SET enabled=?, disabled_at=? WHERE org_id=? AND client_id=?`,
			boolInt(enabled), disabledAt, orgID, clientID)
		if err != nil {
			return err
		}
		rows, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if rows == 0 {
			return fmt.Errorf("%w: %s", ErrClientCredentialNotFound, clientID)
		}
		return nil
	})
	if err != nil {
		return ClientCredential{}, err
	}
	return fetchClientCredential(store.DB(), orgID, clientID)
}

// UpdateClientType changes the client_type for a credential.
func UpdateClientType(store *pgstore.Store, orgID, id, clientType string) (ClientCredential, error) {
	if store == nil {
		return ClientCredential{}, errors.New("database store is required")
	}
	orgID = strings.TrimSpace(orgID)
	if orgID == "" {
		return ClientCredential{}, fmt.Errorf("%w: org_id is required", ErrInvalidClientCredential)
	}
	clientID := normalizeClientID(id)
	if clientID == "" {
		return ClientCredential{}, fmt.Errorf("%w: client_id is required", ErrInvalidClientCredential)
	}
	clientType = strings.TrimSpace(clientType)
	if !ValidClientTypes[clientType] {
		return ClientCredential{}, fmt.Errorf("%w: invalid client_type %q", ErrInvalidClientCredential, clientType)
	}
	res, err := store.DB().Exec(`UPDATE client_credentials SET client_type=?, updated_at=? WHERE org_id=? AND client_id=?`,
		clientType, time.Now().UTC(), orgID, clientID)
	if err != nil {
		return ClientCredential{}, err
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return ClientCredential{}, err
	}
	if rows == 0 {
		return ClientCredential{}, fmt.Errorf("%w: %s", ErrClientCredentialNotFound, clientID)
	}
	return fetchClientCredential(store.DB(), orgID, clientID)
}

// RotateClientCredentialSecret issues a new secret for an EXISTING client
// credential and returns the cleartext once. Everything else about the
// record is deliberately untouched: id, name, client_type, enabled, expiry,
// authorized_repositories, created_at and first_request_at all survive, so
// rotating a credential does not silently widen or narrow what it can reach.
//
// This exists because there was no rotation path at all. The update handler
// accepts enabled/client_type/expiry/authorized_repositories and nothing
// else, and CreateClientCredential refuses an existing id — while
// server_clients.go told operators to "rotate the credential before it
// expires". The one field that looked like rotation, `reset_secret`, only
// changed an analytics event name.
//
// The gap had a cost: rotating qa-datafill-npm-01 on 2026-09-06, after its
// secret was found legible in five QA evidence screenshots, meant editing
// secret_hash directly in the database and restarting the proxy to drop its
// credential cache. That is not a procedure anyone should have to invent
// under time pressure with a leaked secret in the wild.
//
// Callers MUST invoke the server's reloadClientCredentials after this: the
// proxy caches credentials in memory, so a rotation that skips the reload
// leaves the OLD secret working until the process restarts — which is the
// dangerous direction for a rotation.
func RotateClientCredentialSecret(store *pgstore.Store, orgID, id string, expiry *time.Time, expirySet bool) (ClientCredential, string, error) {
	if store == nil {
		return ClientCredential{}, "", errors.New("database store is required")
	}
	orgID = strings.TrimSpace(orgID)
	if orgID == "" {
		return ClientCredential{}, "", fmt.Errorf("%w: org_id is required", ErrInvalidClientCredential)
	}
	clientID := normalizeClientID(id)
	if clientID == "" {
		return ClientCredential{}, "", fmt.Errorf("%w: client_id is required", ErrInvalidClientCredential)
	}

	// Same generator and cost as CreateClientCredential, so a rotated
	// secret is indistinguishable in strength from a freshly issued one.
	secret, err := generateRandomPassword()
	if err != nil {
		return ClientCredential{}, "", err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(secret), bcrypt.DefaultCost)
	if err != nil {
		return ClientCredential{}, "", fmt.Errorf("hash client secret: %w", err)
	}

	// Expiry is the one field a caller may change while rotating, and only
	// when they say so. The CLI's delete+recreate rotate resets to a fresh
	// 90-day window on purpose (see the A7 note in core/cli/auth_client.go:
	// rotation often happens BECAUSE a credential is near expiry, and
	// carrying the old absolute expiry would mint a replacement that expires
	// tomorrow). Preserving is the right default for the other case — a
	// leaked secret, where nothing but the secret should move — so the
	// endpoint takes it explicitly instead of guessing which one you meant.
	var res sql.Result
	if expirySet {
		res, err = store.DB().Exec(
			`UPDATE client_credentials SET secret_hash=?, expiry_date=?, updated_at=? WHERE org_id=? AND client_id=?`,
			string(hash), nullableTime(expiry), time.Now().UTC(), orgID, clientID)
	} else {
		res, err = store.DB().Exec(
			`UPDATE client_credentials SET secret_hash=?, updated_at=? WHERE org_id=? AND client_id=?`,
			string(hash), time.Now().UTC(), orgID, clientID)
	}
	if err != nil {
		return ClientCredential{}, "", err
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return ClientCredential{}, "", err
	}
	if rows == 0 {
		// Not found, or belongs to another org. Both answer the same way:
		// a caller must not be able to probe for client ids across tenants.
		return ClientCredential{}, "", fmt.Errorf("%w: %s", ErrClientCredentialNotFound, clientID)
	}

	record, err := fetchClientCredential(store.DB(), orgID, clientID)
	if err != nil {
		return ClientCredential{}, "", err
	}
	return record, secret, nil
}

// UpdateClientCredentialAccess changes expiry and repository scope fields.
// When reposSet, allRepos widens to every repository; otherwise
// authorizedRepos must name at least one.
func UpdateClientCredentialAccess(store *pgstore.Store, orgID, id string, expiry *time.Time, expirySet bool, allRepos bool, authorizedRepos []string, reposSet bool) (ClientCredential, error) {
	if store == nil {
		return ClientCredential{}, errors.New("database store is required")
	}
	orgID = strings.TrimSpace(orgID)
	if orgID == "" {
		return ClientCredential{}, fmt.Errorf("%w: org_id is required", ErrInvalidClientCredential)
	}
	clientID := normalizeClientID(id)
	if clientID == "" {
		return ClientCredential{}, fmt.Errorf("%w: client_id is required", ErrInvalidClientCredential)
	}
	sets := []string{}
	args := []any{}
	if expirySet {
		sets = append(sets, "expiry_date=?")
		args = append(args, nullableTime(expiry))
	}
	if reposSet {
		all, reposJSON, err := repositoryScope(allRepos, authorizedRepos)
		if err != nil {
			return ClientCredential{}, err
		}
		sets = append(sets, "authorized_repositories=?", "all_repositories=?")
		args = append(args, reposJSON, all)
	}
	if len(sets) == 0 {
		return fetchClientCredential(store.DB(), orgID, clientID)
	}
	sets = append(sets, "updated_at=?")
	args = append(args, time.Now().UTC(), orgID, clientID)
	res, err := store.DB().Exec(`UPDATE client_credentials SET `+strings.Join(sets, ", ")+` WHERE org_id=? AND client_id=?`, args...)
	if err != nil {
		return ClientCredential{}, err
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return ClientCredential{}, err
	}
	if rows == 0 {
		return ClientCredential{}, fmt.Errorf("%w: %s", ErrClientCredentialNotFound, clientID)
	}
	return fetchClientCredential(store.DB(), orgID, clientID)
}

// Offboarding rule: every client a person created is personal (bound to
// that person) except an explicit "service-token", the shared CI/service
// credential. "developer", "end-user" and "ai-agent" are all personal: a
// manager or admin asking for "end-user" keeps that type
// (personalClientType), so filtering on "developer" alone let their laptop
// credential outlive their removal. The filter names the one shared type,
// so an unknown or empty type is disabled too (fail closed).
const sharedClientFilter = `COALESCE(client_type, '') = 'service-token'`

// collectClientIDs runs query in tx and returns the first column, sorted.
func collectClientIDs(tx *sql.Tx, query string, args ...any) ([]string, error) {
	rows, err := tx.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	sort.Strings(out)
	return out, rows.Err()
}

// DisableMemberPersonalClients runs in the transaction that removes userID
// from orgID. It disables every personal client the member created there
// (developer, end-user, ai-agent) and returns them as personal. Service
// tokens stay enabled (offboarding must not break CI) and are returned as
// kept, unless alsoServiceTokens: then they are disabled too and returned
// as serviceTokens, and kept is empty. The caller reloads its credential
// cache after commit. An empty userID disables nothing (legacy clients
// record no creator).
func DisableMemberPersonalClients(tx *sql.Tx, orgID, userID string, alsoServiceTokens bool) (personal, serviceTokens, kept []string, err error) {
	if strings.TrimSpace(userID) == "" {
		return nil, nil, nil, nil
	}
	now := time.Now().UTC()
	if personal, err = collectClientIDs(tx, `UPDATE client_credentials SET enabled=0, disabled_at=?, updated_at=?
		WHERE org_id=? AND created_by_user_id=? AND NOT (`+sharedClientFilter+`) AND enabled<>0
		RETURNING client_id`, now, now, orgID, userID); err != nil {
		return nil, nil, nil, err
	}
	if alsoServiceTokens {
		if serviceTokens, err = collectClientIDs(tx, `UPDATE client_credentials SET enabled=0, disabled_at=?, updated_at=?
			WHERE org_id=? AND created_by_user_id=? AND `+sharedClientFilter+` AND enabled<>0
			RETURNING client_id`, now, now, orgID, userID); err != nil {
			return nil, nil, nil, err
		}
	}
	if kept, err = collectClientIDs(tx, `SELECT client_id FROM client_credentials
		WHERE org_id=? AND created_by_user_id=? AND `+sharedClientFilter+` AND enabled<>0`, orgID, userID); err != nil {
		return nil, nil, nil, err
	}
	return personal, serviceTokens, kept, nil
}

// DisableUserPersonalClients runs in the transaction that disables userID's
// account (users.enabled=0, by SCIM or an admin): it disables the personal
// clients (developer, end-user, ai-agent) the user created in EVERY org,
// keyed by org for the audit rows. A deactivated leaver's laptop credential
// must die with the account, not keep pulling until it expires; service
// tokens stay, as on member removal. Re-enabling the account does not
// re-enable them: the device may have changed hands while the account was
// off, so it signs in again (chainsaw login) and gets a new client. An
// empty userID disables nothing (legacy clients record no creator).
func DisableUserPersonalClients(tx *sql.Tx, userID string) (map[string][]string, error) {
	if strings.TrimSpace(userID) == "" {
		return nil, nil
	}
	now := time.Now().UTC()
	rows, err := tx.Query(`UPDATE client_credentials SET enabled=0, disabled_at=?, updated_at=?
		WHERE created_by_user_id=? AND NOT (`+sharedClientFilter+`) AND enabled<>0
		RETURNING org_id, client_id`, now, now, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]string{}
	for rows.Next() {
		var org, id string
		if err := rows.Scan(&org, &id); err != nil {
			return nil, err
		}
		out[org] = append(out[org], id)
	}
	for org := range out {
		sort.Strings(out[org])
	}
	return out, rows.Err()
}

// DeleteClientCredential removes a credential permanently.
func DeleteClientCredential(store *pgstore.Store, orgID, id string) error {
	return DeleteClientCredentialAudited(store, orgID, id, nil)
}

// DeleteClientCredentialAudited is DeleteClientCredential with auditTx run
// in the delete's transaction (nil: none); an error from it keeps the
// credential, so a failed audit write refuses the delete.
func DeleteClientCredentialAudited(store *pgstore.Store, orgID, id string, auditTx func(tx *sql.Tx) error) error {
	if store == nil {
		return errors.New("database store is required")
	}
	orgID = strings.TrimSpace(orgID)
	if orgID == "" {
		return fmt.Errorf("%w: org_id is required", ErrInvalidClientCredential)
	}
	clientID := normalizeClientID(id)
	if clientID == "" {
		return fmt.Errorf("%w: client_id is required", ErrInvalidClientCredential)
	}
	return store.WithTx(context.Background(), func(tx *sql.Tx) error {
		res, err := tx.Exec(`DELETE FROM client_credentials WHERE org_id=? AND client_id=?`, orgID, clientID)
		if err != nil {
			return err
		}
		rows, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if rows == 0 {
			return fmt.Errorf("%w: %s", ErrClientCredentialNotFound, clientID)
		}
		if auditTx == nil {
			return nil
		}
		return auditTx(tx)
	})
}

func fetchClientCredential(db *sql.DB, orgID, id string) (ClientCredential, error) {
	row := db.QueryRow(`SELECT org_id, client_id, name, client_type, created_by_user_id, enabled, expiry_date, authorized_repositories, all_repositories, minted_by_key_id, created_at, disabled_at
		FROM client_credentials WHERE org_id=? AND client_id=?`, orgID, id)
	meta, _, err := scanClientCredential(row, false)
	return meta, err
}

type credentialScanner interface {
	Scan(dest ...any) error
}

func scanClientCredential(row credentialScanner, includeHash bool) (ClientCredential, string, error) {
	var (
		orgID      string
		clientID   string
		name       sql.NullString
		clientType sql.NullString
		createdBy  sql.NullString
		hash       string
		enabled    int
		expiry     sql.NullTime
		reposRaw   sql.NullString
		allRepos   bool
		mintedBy   sql.NullString
		createdAt  time.Time
		disabled   sql.NullTime
	)
	dest := []any{&orgID, &clientID, &name, &clientType, &createdBy}
	if includeHash {
		dest = append(dest, &hash)
	}
	dest = append(dest, &enabled, &expiry, &reposRaw, &allRepos, &mintedBy, &createdAt, &disabled)
	if err := row.Scan(dest...); err != nil {
		return ClientCredential{}, "", err
	}
	repos, err := parseAuthorizedRepositories(reposRaw.String)
	if err != nil {
		return ClientCredential{}, "", err
	}
	if allRepos {
		repos = nil
	}
	ct := strings.TrimSpace(clientType.String)
	if ct == "" {
		ct = "end-user"
	}
	cred := ClientCredential{
		OrgID:                  orgID,
		ID:                     clientID,
		Name:                   strings.TrimSpace(name.String),
		ClientType:             ct,
		CreatedBy:              strings.TrimSpace(createdBy.String),
		Enabled:                enabled != 0,
		AuthorizedRepositories: repos,
		AllRepositories:        allRepos,
		MintedByKeyID:          strings.TrimSpace(mintedBy.String),
		CreatedAt:              createdAt,
	}
	if expiry.Valid {
		ts := expiry.Time
		cred.Expiry = &ts
	}
	if disabled.Valid {
		ts := disabled.Time
		cred.DisabledAt = &ts
	}
	return cred, hash, nil
}

// repositoryScope resolves a requested scope to the stored pair
// (all_repositories, authorized_repositories JSON). "all" or "*" inside the
// list is an explicit request for all. An empty scope is refused, never
// read as all.
func repositoryScope(all bool, repos []string) (bool, any, error) {
	list, listAll := normalizeAuthorizedRepositories(repos)
	if all || listAll {
		return true, nil, nil
	}
	if len(list) == 0 {
		return false, nil, errNoRepositories
	}
	reposJSON, err := marshalAuthorizedRepositories(list)
	return false, reposJSON, err
}

// normalizeAuthorizedRepositories trims and de-duplicates repos. all reports
// an explicit "all" / "*" entry; the returned list never stands for "all".
func normalizeAuthorizedRepositories(repos []string) (out []string, all bool) {
	seen := map[string]struct{}{}
	for _, repo := range repos {
		repo = strings.TrimSpace(repo)
		if repo == "" {
			continue
		}
		if strings.EqualFold(repo, "all") || repo == "*" {
			all = true
			continue
		}
		key := strings.ToLower(repo)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, repo)
	}
	return out, all
}

func marshalAuthorizedRepositories(repos []string) (any, error) {
	if len(repos) == 0 {
		return nil, nil
	}
	data, err := json.Marshal(repos)
	if err != nil {
		return nil, fmt.Errorf("%w: authorized_repositories", ErrInvalidClientCredential)
	}
	return string(data), nil
}

func parseAuthorizedRepositories(raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	var repos []string
	if err := json.Unmarshal([]byte(raw), &repos); err != nil {
		return nil, fmt.Errorf("%w: authorized_repositories", ErrInvalidClientCredential)
	}
	// A stored "all" entry is not a repository and never widens: only the
	// all_repositories column does.
	out, _ := normalizeAuthorizedRepositories(repos)
	return out, nil
}

func nullableString(v string) any {
	if v = strings.TrimSpace(v); v == "" {
		return nil
	}
	return v
}

func nullableTime(ts *time.Time) any {
	if ts == nil {
		return nil
	}
	return ts.UTC()
}

func normalizeClientID(id string) string {
	return strings.ToLower(strings.TrimSpace(id))
}

func validateClientID(id string) error {
	if id == "" {
		return fmt.Errorf("%w: client_id is required", ErrInvalidClientCredential)
	}
	if !clientIDPattern.MatchString(id) {
		return fmt.Errorf("%w: client_id must be 3-32 characters: lowercase letters, numbers, dash or underscore", ErrInvalidClientCredential)
	}
	return nil
}
