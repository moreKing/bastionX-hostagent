package firewall

import (
	"errors"
	"fmt"
	"net"
	"strings"

	"gorm.io/gorm"
)

// 名单类型：仅小写 white / black
const (
	ListWhite = "white"
	ListBlack = "black"
)

// AddListIP 校验 IP → 事务内先写库，再写防火墙；防火墙失败则事务回滚
// listType 必须是 white 或 black
func AddListIP(rawIP, listType string) (any, error) {
	if listType != ListWhite && listType != ListBlack {
		return nil, fmt.Errorf("type 仅支持 white/black: %s", listType)
	}

	rawIP = strings.TrimSpace(rawIP)
	parsed := net.ParseIP(rawIP)
	if parsed == nil {
		return nil, fmt.Errorf("非法 IP: %s", rawIP)
	}
	ip := parsed.String()
	ver := "v6"
	if parsed.To4() != nil {
		ver = "v4"
	}

	db, err := openIPDB()
	if err != nil {
		return nil, err
	}

	set := setFor(listType, ver)
	addNft := fmt.Sprintf("add element inet %s %s { %s }\n", TableName, set, ip)

	var result any
	err = db.Transaction(func(tx *gorm.DB) error {
		// 1. 先写库
		if listType == ListWhite {
			row := WhiteListIP{IP: ip, Type: ver}
			if err := tx.Create(&row).Error; err != nil {
				return fmt.Errorf("写入白名单失败: %w", err)
			}
			result = row
		} else {
			row := BlackListIP{IP: ip, Type: ver}
			if err := tx.Create(&row).Error; err != nil {
				return fmt.Errorf("写入黑名单失败: %w", err)
			}
			result = row
		}

		// 2. 再写防火墙；失败返回 error → 事务自动回滚库
		if err := runNft(addNft); err != nil {
			return fmt.Errorf("写入防火墙失败: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// DeleteListIP 按 id 删除：事务内先删库，再删防火墙；防火墙失败则回滚库
func DeleteListIP(listType string, id uint) error {
	if listType != ListWhite && listType != ListBlack {
		return fmt.Errorf("type 仅支持 white/black: %s", listType)
	}
	if id == 0 {
		return errors.New("id 不能为空")
	}

	db, err := openIPDB()
	if err != nil {
		return err
	}

	return db.Transaction(func(tx *gorm.DB) error {
		if listType == ListWhite {
			var row WhiteListIP
			if err := tx.First(&row, id).Error; err != nil {
				if errors.Is(err, gorm.ErrRecordNotFound) {
					return fmt.Errorf("白名单记录不存在: id=%d", id)
				}
				return err
			}
			if err := tx.Delete(&row).Error; err != nil {
				return err
			}
			// 2. 再删防火墙；元素已不存在视为成功，避免整笔回滚
			if err := deleteNftElement(setFor(ListWhite, row.Type), row.IP); err != nil {
				return fmt.Errorf("从防火墙删除失败: %w", err)
			}
			return nil
		}

		var row BlackListIP
		if err := tx.First(&row, id).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return fmt.Errorf("黑名单记录不存在: id=%d", id)
			}
			return err
		}
		if err := tx.Delete(&row).Error; err != nil {
			return err
		}
		if err := deleteNftElement(setFor(ListBlack, row.Type), row.IP); err != nil {
			return fmt.Errorf("从防火墙删除失败: %w", err)
		}
		return nil
	})
}

func setFor(listType, ipVer string) string {
	if listType == ListWhite {
		if ipVer == "v6" {
			return SetWhitelist6
		}
		return SetWhitelist
	}
	if ipVer == "v6" {
		return SetBlacklist6
	}
	return SetBlacklist
}

// deleteNftElement 删除 set 元素；元素不存在视为成功（幂等）
func deleteNftElement(set, ip string) error {
	script := fmt.Sprintf("delete element inet %s %s { %s }\n", TableName, set, ip)
	err := runNft(script)
	if err == nil {
		return nil
	}
	msg := err.Error()
	if strings.Contains(msg, "No such file or directory") ||
		strings.Contains(msg, "does not exist") {
		return nil
	}
	return err
}

// ListIPResult 分页结果
type ListIPResult struct {
	Total int64 `json:"total"`
	Page  int   `json:"page"`
	Size  int   `json:"size"`
	List  any   `json:"list"`
}

// ListListIPs 分页 + 模糊搜索 IP；page 从 0 开始
func ListListIPs(listType string, page, size int, search string) (*ListIPResult, error) {
	if listType != ListWhite && listType != ListBlack {
		return nil, fmt.Errorf("type 仅支持 white/black: %s", listType)
	}
	if page < 0 {
		page = 0
	}
	if size < 1 || size > 100 {
		size = 20
	}

	db, err := openIPDB()
	if err != nil {
		return nil, err
	}

	if listType == ListWhite {
		return pageQuery[WhiteListIP](db, page, size, search)
	}
	return pageQuery[BlackListIP](db, page, size, search)
}

func pageQuery[T any](db *gorm.DB, page, size int, search string) (*ListIPResult, error) {
	var total int64
	base := db.Model(new(T))
	if s := strings.TrimSpace(search); s != "" {
		base = base.Where("ip LIKE ?", "%"+s+"%")
	}
	if err := base.Count(&total).Error; err != nil {
		return nil, err
	}

	var rows []T
	q := db.Model(new(T))
	if s := strings.TrimSpace(search); s != "" {
		q = q.Where("ip LIKE ?", "%"+s+"%")
	}
	if err := q.Order("id DESC").
		Offset(page * size).Limit(size).
		Find(&rows).Error; err != nil {
		return nil, err
	}
	return &ListIPResult{Total: total, Page: page, Size: size, List: rows}, nil
}
