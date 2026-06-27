package persistence

import (
	"context"
	"errors"
	"fmt"
	"time"

	. "github.com/navidrome/navidrome/db/sqlb"
	"github.com/navidrome/navidrome/log"
	"github.com/navidrome/navidrome/model"
	"github.com/navidrome/navidrome/model/id"
	"github.com/navidrome/navidrome/utils"
)

type appPasswordRepository struct {
	sqlRepository
}

func newAppPasswordRepository(db DBTX) model.AppPasswordRepository {
	r := &appPasswordRepository{newRepository[model.AppPassword](db, "user_app_password", tableConfig{})}
	// Ensure the shared encryption key has been initialized. The user
	// repository normally does this on first use; in code paths that touch
	// app passwords before any user repository is constructed we need it
	// here too.
	once.Do(func() {
		ur := &userRepository{
			sqlRepository: newRepository[model.User](db, "user", tableConfig{}),
			property:      newPropertyRepository(db),
		}
		_ = ur.initPasswordEncryptionKey(context.Background())
	})
	return r
}

func (r *appPasswordRepository) Put(ctx context.Context, ap *model.AppPassword) error {
	if ap.UserID == "" {
		return errors.New("user_id is required")
	}
	if ap.Name == "" {
		return errors.New("name is required")
	}
	if ap.NewPassword == "" {
		return errors.New("password is required")
	}
	if ap.ID == "" {
		ap.ID = id.NewRandom()
	}
	if ap.CreatedAt.IsZero() {
		ap.CreatedAt = time.Now()
	}

	encrypted, err := utils.Encrypt(ctx, encKey, ap.NewPassword)
	if err != nil {
		return fmt.Errorf("encrypting app password: %w", err)
	}
	plain := ap.NewPassword
	insert := Insert(r.tableName).
		Set("id", ap.ID).
		Set("user_id", ap.UserID).
		Set("name", ap.Name).
		Set("password", encrypted).
		Set("created_at", ap.CreatedAt)
	if _, err := r.executeSQL(ctx, insert); err != nil {
		return err
	}
	// Restore the in-memory plaintext for the caller (one-time display)
	// and clear NewPassword so it can't accidentally be reused.
	ap.Password = plain
	ap.NewPassword = ""
	return nil
}

func (r *appPasswordRepository) Get(ctx context.Context, idVal string) (*model.AppPassword, error) {
	sel := r.newSelect(ctx).Columns("*").Where(Eq{"id": idVal})
	res, err := r.queryOne[model.AppPassword](ctx, sel)
	if err != nil {
		return nil, err
	}
	// Get is intended for callers who need metadata only (ownership checks,
	// UI display). The encrypted blob never leaves the package — auth uses
	// FindActiveByUser, which decrypts.
	res.Password = ""
	return &res, nil
}

func (r *appPasswordRepository) List(ctx context.Context, userID string) (model.AppPasswords, error) {
	sel := r.newSelect(ctx).Columns("*").Where(Eq{"user_id": userID}).OrderBy("created_at DESC")
	res, err := r.queryAll[model.AppPasswords](ctx, sel)
	if err != nil {
		return nil, err
	}
	// Never expose the encrypted blob via List — it's only used internally.
	for i := range res {
		res[i].Password = ""
	}
	return res, nil
}

func (r *appPasswordRepository) FindActiveByUser(ctx context.Context, userID string) (model.AppPasswords, error) {
	sel := r.newSelect(ctx).Columns("*").
		Where(Eq{"user_id": userID}).
		Where(Eq{"revoked_at": nil})
	res, err := r.queryAll[model.AppPasswords](ctx, sel)
	if err != nil {
		return nil, err
	}
	for i := range res {
		plain, err := utils.Decrypt(ctx, encKey, res[i].Password)
		if err != nil {
			log.Error(ctx, "Error decrypting app password", "id", res[i].ID, "userID", userID, err)
			continue
		}
		res[i].Password = plain
	}
	return res, nil
}

func (r *appPasswordRepository) Revoke(ctx context.Context, idVal string) error {
	upd := Update(r.tableName).
		Where(Eq{"id": idVal}).
		Where(Eq{"revoked_at": nil}).
		Set("revoked_at", time.Now())
	count, err := r.executeSQL(ctx, upd)
	if err != nil {
		return err
	}
	if count == 0 {
		return model.ErrNotFound
	}
	return nil
}

func (r *appPasswordRepository) RevokeAllForUser(ctx context.Context, userID string) (int64, error) {
	upd := Update(r.tableName).
		Where(Eq{"user_id": userID}).
		Where(Eq{"revoked_at": nil}).
		Set("revoked_at", time.Now())
	return r.executeSQL(ctx, upd)
}

func (r *appPasswordRepository) Touch(ctx context.Context, idVal string) error {
	// Filter on revoked_at to avoid bumping last_used_at on a revoked row
	// under a TOCTOU race (a request mid-auth completing after another
	// request revokes the same app password). Misleading audit data
	// otherwise.
	upd := Update(r.tableName).
		Where(Eq{"id": idVal}).
		Where(Eq{"revoked_at": nil}).
		Set("last_used_at", time.Now())
	_, err := r.executeSQL(ctx, upd)
	return err
}

var _ model.AppPasswordRepository = (*appPasswordRepository)(nil)
