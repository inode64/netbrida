package kyocera

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/transport/web"
)

const (
	startPage  = "/startwlm/Start_Wlm.htm"
	startModel = "/js/jssrc/model/startwlm/Start_Wlm.model.htm" +
		"?arg1=&arg2=&arg3=&arg4=&arg5=&arg6=&arg8=&arg9=&arg10=0&arg11="
	loginCGI      = "/startwlm/login.cgi"
	setCGI        = "/basic/set.cgi"
	modelPrefix   = "/js/jssrc/model/basic/"
	listModel     = "AddrBook_Addr.model.htm"
	contactModel  = "AddrBook_Addr_NewCntct_Prpty.model.htm"
	logoutTimeout = 5 * time.Second
)

type session struct {
	web   *web.Session
	token string
}

func withSession(ctx context.Context, req *action.Request, work func(*session) error) error {
	if !req.Device.OwnPassword() {
		return fmt.Errorf(
			"%w: address book requires the printer's own password or password_file",
			action.ErrUnsupported,
		)
	}

	client, err := web.NewWithTLS(req.Address(), req.Device.TLS.CAFile, req.Device.TLS.SkipVerify)
	if err != nil {
		return err
	}

	client.UseHTTPS()
	login := &session{web: client, token: ""}

	err = login.login(ctx, req)
	if err != nil && login.token == "" {
		return err
	}

	if err == nil {
		err = work(login)
	}

	logoutCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), logoutTimeout)
	defer cancel()

	logoutErr := login.logout(logoutCtx)

	return errors.Join(err, logoutErr)
}

func (s *session) login(ctx context.Context, req *action.Request) error {
	password, err := req.Password()
	if err != nil {
		return err
	}

	// The root page creates the cookie required even by the public login model.
	for _, path := range []string{"/", startPage} {
		_, err = s.web.Get(ctx, path, web.Referer(s.web.URL("/")))
		if err != nil {
			return err
		}
	}

	page, err := s.model(ctx, startModel)
	if err != nil {
		return err
	}

	mode := page.values["f_getAuthModeIndex"]
	if mode == "" {
		return fmt.Errorf("%w: no authentication mode", errModel)
	}

	form := loginForm("authLogin", s.token)
	form.Add("arg01_UserName", req.User())
	form.Add("arg02_Password", password)
	form.Add("arg03_LoginType", mode)
	form.Add("arg04_LoginFrom", "_wlm_login")
	form.Add("arg05_AccountId", "")
	form.Add("arg06_DomainName", "")

	_, err = s.web.Post(ctx, loginCGI, form, web.Referer(s.web.URL(startPage)))
	if err != nil {
		return err
	}

	page, err = s.model(ctx, startModel)
	if err != nil {
		return err
	}

	if page.values["userType"] != "_login_admin" || s.token == "" {
		return fmt.Errorf("%w: printer did not grant administrator access; login was not retried", action.ErrDenied)
	}

	return nil
}

func loginForm(function, token string) web.Form {
	return web.Values("failhtmfile", startPage, "okhtmfile", startPage, "func", function, "hidden", token)
}

func (s *session) logout(ctx context.Context) error {
	_, err := s.model(ctx, startModel)
	if err != nil {
		return fmt.Errorf("prepare printer logout: %w", err)
	}

	response, err := s.web.Post(ctx, loginCGI, loginForm("authLogout", s.token), web.Referer(s.web.URL(startPage)))
	if err != nil {
		return fmt.Errorf("printer logout: %w", err)
	}

	if !response.Success() {
		return fmt.Errorf("%w: logout HTTP %d", errModel, response.Status)
	}

	page, err := s.model(ctx, startModel)
	if err != nil {
		return fmt.Errorf("verify printer logout: %w", err)
	}

	if page.values["userType"] == "_login_admin" {
		return fmt.Errorf("%w: printer did not end the administrator session", errModel)
	}

	return nil
}

func (s *session) model(ctx context.Context, path string) (model, error) {
	response, err := s.web.Get(ctx, path, web.Referer(s.web.URL(startPage)))
	if err != nil {
		return model{}, err
	}

	if response.Status != http.StatusOK {
		return model{}, fmt.Errorf("%w: model HTTP %d", errModel, response.Status)
	}

	result, err := parseModel(response.Text())
	if err != nil {
		return result, err
	}

	s.token = result.values["hiddenvalue"]
	if path != startModel && s.token == "" {
		return result, fmt.Errorf("%w: address book session expired", action.ErrDenied)
	}

	return result, nil
}
