package firewall

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"host-agent/logger"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

// 白名单优先级比较高，因为白名单只能手动添加，但是黑名单是系统自动封禁比较多

// IP白名单
type WhiteListIP struct {
	ID uint   `json:"id"`
	IP string `json:"ip"`

	Type string `json:"type" gorm:"type:varchar(8);index:idx_white_type_id,priority:1"` // v4 v6

	CreatedAt int64 `json:"createdAt" gorm:"autoCreateTime:milli"`
}

// IP黑名单
type BlackListIP struct {
	ID uint   `json:"id"`
	IP string `json:"ip"`

	Type string `json:"type" gorm:"type:varchar(8);index:idx_black_type_id,priority:1"` // v4 v6

	CreatedAt int64 `json:"createdAt" gorm:"autoCreateTime:milli"`
}

// DefaultDBPath 白/黑名单 SQLite 默认路径
const DefaultDBPath = "/var/bastionx/agent/firewall-policy.db"

// nft set 名称（bastionx-prerouting-filter 引用）
const (
	SetWhitelist  = "bastionx-whitelist"
	SetWhitelist6 = "bastionx-whitelist6"
	SetBlacklist  = "bastionx-blacklist"
	SetBlacklist6 = "bastionx-blacklist6"
)

const ipBatchSize = 1000

var dbPath = DefaultDBPath

// SetDBPath 覆盖 SQLite 路径（需在 Init 前调用）
func SetDBPath(p string) {
	if strings.TrimSpace(p) != "" {
		dbPath = p
	}
}

func openIPDB() (*gorm.DB, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0755); err != nil {
		return nil, err
	}
	db, err := gorm.Open(sqlite.Open(dbPath), &gorm.Config{
		Logger: gormlogger.Default.LogMode(gormlogger.Silent),
	})
	if err != nil {
		return nil, err
	}
	sqlDB, err := db.DB()
	if err != nil {
		return nil, err
	}
	sqlDB.SetMaxOpenConns(1)
	if err := db.AutoMigrate(&WhiteListIP{}, &BlackListIP{}); err != nil {
		return nil, err
	}
	return db, nil
}

// ipRow 通用查询行
type ipRow struct {
	ID uint
	IP string
}

// LoadIPsToNft 启动时分批写入 nft set（v4/v6 分开，每批 1000）
func LoadIPsToNft() error {
	db, err := openIPDB()
	if err != nil {
		return err
	}

	jobs := []struct {
		table string // 固定常量，非外部输入
		set   string
		typ   string
	}{
		{"white_list_ips", SetWhitelist, "v4"},
		{"white_list_ips", SetWhitelist6, "v6"},
		{"black_list_ips", SetBlacklist, "v4"},
		{"black_list_ips", SetBlacklist6, "v6"},
	}

	for _, j := range jobs {
		var lastID uint
		total := 0
		for {
			var rows []ipRow
			if err := db.Table(j.table).
				Select("id", "ip").
				Where("type = ? AND id > ?", j.typ, lastID).
				Order("id").
				Limit(ipBatchSize).
				Find(&rows).Error; err != nil {
				return fmt.Errorf("%s/%s: %w", j.table, j.typ, err)
			}

			ips := make([]string, 0, len(rows))
			for _, r := range rows {
				lastID = r.ID
				if ip := strings.TrimSpace(r.IP); ip != "" {
					ips = append(ips, ip)
				}
			}

			if len(ips) > 0 {
				script := fmt.Sprintf("add element inet %s %s { %s }\n",
					TableName, j.set, strings.Join(ips, ", "))
				if err := runNft(script); err != nil {
					return fmt.Errorf("add element %s: %w", j.set, err)
				}
				total += len(ips)
			}

			if len(rows) < ipBatchSize {
				break
			}
		}
		if total > 0 {
			logger.Info("已写入 nft set ", j.set, ": ", total, " 条 (", j.typ, ")")
		}
	}
	return nil
}
