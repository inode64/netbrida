package switches

import (
	"context"
	"errors"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/passwd"
	"github.com/inode64/netbrida/internal/secret"
)

func (s *Set) passwordSpec(families []string) *action.Spec {
	return passwd.Spec(config.KindSwitch, families, s.password)
}

// password changes the web password: the switch keeps the change in its running configuration until
// saved, so a reboot brings back the old password if the new one did not work.
func (s *Set) password(ctx context.Context, req *action.Request) error {
	family, err := s.Family(req.Family)
	if err != nil {
		return err
	}

	return passwd.Change(ctx, req, &device{req: req, family: family})
}

type device struct {
	req    *action.Request
	family *Family
}

//nolint:ireturn // passwd.Change works with any device type.
func (d *device) Login(ctx context.Context, password string) (passwd.Session, error) {
	conn, err := OpenAs(ctx, d.req, d.family, d.req.User(), password)
	if err != nil {
		return nil, err
	}

	return &session{conn: conn, masker: d.req.Masker}, nil
}

func (*device) Refused(err error) bool { return errors.Is(err, ErrLogin) }

type session struct {
	conn   *Conn
	masker *secret.Masker
}

func (s *session) Change(ctx context.Context, user, current, next string) error {
	return s.conn.Session.ChangePassword(ctx, s.masker, user, current, next)
}

func (s *session) Save(ctx context.Context) error {
	return s.conn.Session.Save(ctx)
}

func (s *session) Close(ctx context.Context) error { return s.conn.Close(ctx) }
