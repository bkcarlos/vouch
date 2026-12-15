package cli

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"text/tabwriter"

	gplogger "github.com/bkcarlos/goparts/logger"
	"github.com/google/uuid"

	"vouch/internal/config"
	"vouch/internal/database"
	"vouch/internal/model"
	"vouch/internal/repository"
	"vouch/internal/security"
	"vouch/internal/service"
)

const cliUserAgent = "vouch-cli"

// RunUserCommand executes `vouch user <subcommand> ...`.
func RunUserCommand(ctx context.Context, args []string) error {
	envFile, rest := extractEnvFlag(args)
	if len(rest) == 0 || isHelpArg(rest[0]) {
		PrintUserUsage(os.Stdout)
		return nil
	}

	subcmd := rest[0]
	subArgs := rest[1:]

	// Allow `<subcmd> --help` without touching PostgreSQL.
	for _, a := range subArgs {
		if isHelpArg(a) {
			return runSubcommandHelp(subcmd)
		}
	}

	cfg, err := config.LoadWithEnvFile(envFile)
	if err != nil {
		return fmt.Errorf("加载配置失败: %w（可通过 --env 指定配置文件，或设置 VOUCH_DATABASE_URL）", err)
	}

	logger, err := gplogger.New(gplogger.Config{Format: "text", Writer: io.Discard})
	if err != nil {
		return fmt.Errorf("初始化日志器失败: %w", err)
	}
	pool, err := database.Connect(ctx, cfg.DatabaseURL)
	if err != nil {
		return fmt.Errorf("连接 PostgreSQL 失败: %w", err)
	}
	defer pool.Close()

	repo := repository.New(pool)
	svc := service.New(cfg, repo, logger)

	switch subcmd {
	case "list", "ls":
		return cmdUserList(ctx, svc, subArgs)
	case "create", "add":
		return cmdUserCreate(ctx, svc, subArgs)
	case "passwd", "reset-password":
		return cmdUserPasswd(ctx, svc, subArgs)
	case "enable":
		return cmdUserSetStatus(ctx, svc, subArgs, model.UserStatusActive)
	case "disable":
		return cmdUserSetStatus(ctx, svc, subArgs, model.UserStatusDisabled)
	case "promote":
		return cmdUserSetAdmin(ctx, svc, subArgs, true)
	case "demote":
		return cmdUserSetAdmin(ctx, svc, subArgs, false)
	case "kick":
		return cmdUserKick(ctx, svc, subArgs)
	case "delete", "rm":
		return cmdUserDelete(ctx, svc, subArgs)
	default:
		PrintUserUsage(os.Stderr)
		return fmt.Errorf("未知子命令: %q", subcmd)
	}
}

func PrintUserUsage(w io.Writer) {
	fmt.Fprint(w, `用法:
  vouch user [--env <path>] <子命令> [参数]

子命令:
  list, ls      查看用户列表
  create, add   创建新用户
  passwd        重置用户密码（并强制下线其全部会话）
  enable        启用用户
  disable       禁用用户（并立即踢出其全部会话）
  promote       授予超级管理员权限
  demote        撤销超级管理员权限
  kick          强制下线指定用户的全部在线会话
  delete, rm    删除用户

通用选项:
  --env <path>  指定环境变量文件（默认依次尝试 .env 和 /etc/vouch/vouch.env）

示例:
  vouch user list
  vouch user create -u alice -n "Alice" -e alice@yourdomain.com --generate
  vouch user create -u bob --super-admin
  vouch user passwd alice --generate
  vouch user disable alice
  vouch user delete alice -y
`)
}

func runSubcommandHelp(subcmd string) error {
	switch subcmd {
	case "list", "ls":
		fmt.Println("用法: vouch user list [--q <关键词>] [--status active|disabled] [--limit 100]")
	case "create", "add":
		fmt.Println("用法: vouch user create -u <用户名> [-n <显示名>] [-e <邮箱>] [-p <密码> | --generate | --password-stdin] [--super-admin]")
	case "passwd", "reset-password":
		fmt.Println("用法: vouch user passwd <用户名> [-p <新密码> | --generate | --password-stdin]")
	case "enable":
		fmt.Println("用法: vouch user enable <用户名>")
	case "disable":
		fmt.Println("用法: vouch user disable <用户名>")
	case "promote":
		fmt.Println("用法: vouch user promote <用户名>")
	case "demote":
		fmt.Println("用法: vouch user demote <用户名>")
	case "kick":
		fmt.Println("用法: vouch user kick <用户名>")
	case "delete", "rm":
		fmt.Println("用法: vouch user delete <用户名> [-y|--yes]")
	default:
		PrintUserUsage(os.Stdout)
	}
	return nil
}

// extractEnvFlag strips --env <file> or --env=<file> from anywhere in args.
func extractEnvFlag(args []string) (string, []string) {
	var envFile string
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--env" && i+1 < len(args) {
			envFile = args[i+1]
			i++
			continue
		}
		if strings.HasPrefix(a, "--env=") {
			envFile = strings.TrimPrefix(a, "--env=")
			continue
		}
		out = append(out, a)
	}
	return envFile, out
}

func isHelpArg(s string) bool {
	return s == "-h" || s == "--help" || s == "help"
}

// ---------- Subcommands ----------

func cmdUserList(ctx context.Context, svc *service.Service, args []string) error {
	fs := flag.NewFlagSet("user list", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	q := fs.String("q", "", "search query")
	status := fs.String("status", "", "status filter (active|disabled)")
	limit := fs.Int("limit", 100, "max rows")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *limit <= 0 || *limit > 500 {
		*limit = 100
	}

	users, total, err := svc.AdminListUsers(ctx, *q, *status, 1, *limit)
	if err != nil {
		return err
	}

	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "USERNAME\tDISPLAY_NAME\tEMAIL\tSTATUS\tROLE\tLAST_LOGIN\tID")
	for _, u := range users {
		role := formatUserRoles(u.Roles)
		lastLogin := "-"
		if u.LastLoginAt != nil {
			lastLogin = u.LastLoginAt.Local().Format("2006-01-02 15:04:05")
		}
		email := u.Email
		if email == "" {
			email = "-"
		}
		display := u.DisplayName
		if display == "" {
			display = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			u.Username, display, email, u.Status, role, lastLogin, u.ID.String())
	}
	_ = tw.Flush()
	fmt.Printf("\n共 %d 位用户（显示 %d 条）\n", total, len(users))
	return nil
}

func cmdUserCreate(ctx context.Context, svc *service.Service, args []string) error {
	fs := flag.NewFlagSet("user create", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var username, displayName, email, password string
	var generatePwd, passwordStdin, superAdmin bool

	fs.StringVar(&username, "username", "", "username")
	fs.StringVar(&username, "u", "", "username")
	fs.StringVar(&displayName, "display-name", "", "display name")
	fs.StringVar(&displayName, "n", "", "display name")
	fs.StringVar(&email, "email", "", "email")
	fs.StringVar(&email, "e", "", "email")
	fs.StringVar(&password, "password", "", "password")
	fs.StringVar(&password, "p", "", "password")
	fs.BoolVar(&generatePwd, "generate", false, "generate random password")
	fs.BoolVar(&passwordStdin, "password-stdin", false, "read password from stdin")
	fs.BoolVar(&superAdmin, "super-admin", false, "grant super admin")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if username == "" && fs.NArg() > 0 {
		username = fs.Arg(0)
	}
	if strings.TrimSpace(username) == "" {
		return errors.New("请提供用户名（例如: vouch user create -u alice）")
	}

	pwd, generated, err := resolvePassword(password, generatePwd, passwordStdin)
	if err != nil {
		return err
	}

	var roleIDs []uuid.UUID
	if superAdmin {
		r, err := svc.AdminGetRoleByCode(ctx, model.SystemRoleSuperAdmin)
		if err != nil {
			return fmt.Errorf("lookup super_admin role: %w", err)
		}
		roleIDs = []uuid.UUID{r.ID}
	}

	u, err := svc.AdminCreateUser(ctx, nil, service.CreateUserInput{
		Username:    username,
		DisplayName: displayName,
		Email:       email,
		Password:    pwd,
		RoleIDs:     roleIDs,
	}, "127.0.0.1", cliUserAgent)
	if err != nil {
		return err
	}

	fmt.Printf("用户创建成功:\n  ID:       %s\n  Username: %s\n  Role:     %s\n",
		u.ID.String(), u.Username, formatUserRoles(u.Roles))
	if generated {
		fmt.Printf("  Password: %s\n", pwd)
	}
	return nil
}

func cmdUserPasswd(ctx context.Context, svc *service.Service, args []string) error {
	fs := flag.NewFlagSet("user passwd", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var username, password string
	var generatePwd, passwordStdin bool

	fs.StringVar(&username, "username", "", "username")
	fs.StringVar(&username, "u", "", "username")
	fs.StringVar(&password, "password", "", "new password")
	fs.StringVar(&password, "p", "", "new password")
	fs.BoolVar(&generatePwd, "generate", false, "generate random password")
	fs.BoolVar(&passwordStdin, "password-stdin", false, "read password from stdin")

	// Support positional `<username>` before flags (e.g., `vouch user passwd alice --generate`).
	reordered := moveLeadingPositionalToEnd(args)
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	if username == "" && fs.NArg() > 0 {
		username = fs.Arg(0)
	}
	if strings.TrimSpace(username) == "" {
		return errors.New("请提供用户名（例如: vouch user passwd alice）")
	}

	target, err := svc.AdminGetUserByUsername(ctx, username)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return fmt.Errorf("用户 %q 不存在", username)
		}
		return err
	}

	pwd, generated, err := resolvePassword(password, generatePwd, passwordStdin)
	if err != nil {
		return err
	}

	if err := svc.AdminResetPassword(ctx, nil, target.ID, pwd, "127.0.0.1", cliUserAgent); err != nil {
		return err
	}

	fmt.Printf("已重置用户 %s 的密码，并强制下线其全部在线会话。\n", target.Username)
	if generated {
		fmt.Printf("  New Password: %s\n", pwd)
	}
	return nil
}

func cmdUserSetStatus(ctx context.Context, svc *service.Service, args []string, status string) error {
	username := firstArg(args)
	if username == "" {
		return fmt.Errorf("请提供用户名（例如: vouch user %s alice）", map[string]string{"active": "enable", "disabled": "disable"}[status])
	}
	target, err := svc.AdminGetUserByUsername(ctx, username)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return fmt.Errorf("用户 %q 不存在", username)
		}
		return err
	}
	_, err = svc.AdminUpdateUser(ctx, nil, target.ID, service.UpdateUserInput{
		Email:       target.Email,
		DisplayName: target.DisplayName,
		Status:      status,
	}, "127.0.0.1", cliUserAgent)
	if err != nil {
		return err
	}
	if status == model.UserStatusDisabled {
		fmt.Printf("已禁用用户 %s（并踢出其全部在线会话）。\n", target.Username)
	} else {
		fmt.Printf("已启用用户 %s。\n", target.Username)
	}
	return nil
}

func cmdUserSetAdmin(ctx context.Context, svc *service.Service, args []string, isSuperAdmin bool) error {
	username := firstArg(args)
	if username == "" {
		action := "promote"
		if !isSuperAdmin {
			action = "demote"
		}
		return fmt.Errorf("请提供用户名（例如: vouch user %s alice）", action)
	}
	target, err := svc.AdminGetUserByUsername(ctx, username)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return fmt.Errorf("用户 %q 不存在", username)
		}
		return err
	}
	_, err = svc.AdminSetUserSuperAdminRole(ctx, nil, target.ID, isSuperAdmin, "127.0.0.1", cliUserAgent)
	if err != nil {
		return err
	}
	if isSuperAdmin {
		fmt.Printf("已授予用户 %s 超级管理员权限。\n", target.Username)
	} else {
		fmt.Printf("已撤销用户 %s 的超级管理员权限。\n", target.Username)
	}
	return nil
}

func cmdUserKick(ctx context.Context, svc *service.Service, args []string) error {
	username := firstArg(args)
	if username == "" {
		return errors.New("请提供用户名（例如: vouch user kick alice）")
	}
	target, err := svc.AdminGetUserByUsername(ctx, username)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return fmt.Errorf("用户 %q 不存在", username)
		}
		return err
	}
	if err := svc.AdminRevokeAllUserSessions(ctx, nil, target.ID, "127.0.0.1", cliUserAgent); err != nil {
		return err
	}
	fmt.Printf("已强制下线用户 %s 的全部在线会话。\n", target.Username)
	return nil
}

func cmdUserDelete(ctx context.Context, svc *service.Service, args []string) error {
	fs := flag.NewFlagSet("user delete", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var yes bool
	fs.BoolVar(&yes, "yes", false, "skip confirmation")
	fs.BoolVar(&yes, "y", false, "skip confirmation")

	if err := fs.Parse(moveLeadingPositionalToEnd(args)); err != nil {
		return err
	}
	username := fs.Arg(0)
	if strings.TrimSpace(username) == "" {
		return errors.New("请提供用户名（例如: vouch user delete alice）")
	}
	target, err := svc.AdminGetUserByUsername(ctx, username)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return fmt.Errorf("用户 %q 不存在", username)
		}
		return err
	}

	if !yes {
		fmt.Printf("确认永久删除用户 %q（含其会话与应用授权）？输入 yes 确认: ", target.Username)
		reader := bufio.NewReader(os.Stdin)
		line, _ := reader.ReadString('\n')
		if strings.ToLower(strings.TrimSpace(line)) != "yes" {
			fmt.Println("已取消。")
			return nil
		}
	}

	if err := svc.AdminDeleteUser(ctx, nil, target.ID, "127.0.0.1", cliUserAgent); err != nil {
		return err
	}
	fmt.Printf("已删除用户 %s。\n", target.Username)
	return nil
}

// ---------- Helpers ----------

func firstArg(args []string) string {
	for _, a := range args {
		if !strings.HasPrefix(a, "-") && strings.TrimSpace(a) != "" {
			return strings.TrimSpace(a)
		}
	}
	return ""
}

// moveLeadingPositionalToEnd lets Go's flag.FlagSet parse `vouch user passwd alice --generate`.
func moveLeadingPositionalToEnd(args []string) []string {
	if len(args) > 1 && !strings.HasPrefix(args[0], "-") {
		out := make([]string, 0, len(args))
		out = append(out, args[1:]...)
		out = append(out, args[0])
		return out
	}
	return args
}

func formatUserRoles(roles []model.RoleSummary) string {
	if len(roles) == 0 {
		return "user"
	}
	codes := make([]string, 0, len(roles))
	for _, r := range roles {
		codes = append(codes, r.Code)
	}
	return strings.Join(codes, ",")
}

func resolvePassword(explicit string, generate, fromStdin bool) (string, bool, error) {
	if explicit != "" {
		return explicit, false, nil
	}
	if generate {
		p, err := security.GenerateRandomPassword(20)
		return p, true, err
	}
	if fromStdin {
		b, err := io.ReadAll(os.Stdin)
		if err != nil {
			return "", false, err
		}
		p := strings.TrimRight(string(b), "\r\n")
		if p == "" {
			return "", false, errors.New("从标准输入读取的密码为空")
		}
		return p, false, nil
	}

	p1, err := promptPassword("请输入密码（至少 8 位）: ")
	if err != nil {
		return "", false, err
	}
	p2, err := promptPassword("请再次确认密码: ")
	if err != nil {
		return "", false, err
	}
	if p1 != p2 {
		return "", false, errors.New("两次输入的密码不一致")
	}
	return p1, false, nil
}

func promptPassword(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	tty := isTerminal(os.Stdin)
	if tty {
		_ = setEcho(false)
		defer func() {
			_ = setEcho(true)
			fmt.Fprintln(os.Stderr)
		}()
	}
	reader := bufio.NewReader(os.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func isTerminal(f *os.File) bool {
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return (info.Mode() & os.ModeCharDevice) != 0
}

func setEcho(enable bool) error {
	arg := "-echo"
	if enable {
		arg = "echo"
	}
	cmd := exec.Command("stty", arg)
	cmd.Stdin = os.Stdin
	return cmd.Run()
}
