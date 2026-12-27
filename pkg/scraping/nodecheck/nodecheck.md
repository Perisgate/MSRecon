# nodecheck

ตัวสแกนแบบอ่านอย่างเดียวสำหรับโปรเจกต์ Node.js และแคชในเครื่อง ไม่เรียก package manager ไม่ติดตั้งหรือรันโค้ดจากแพ็กเกจ และไม่ส่งชื่อแพ็กเกจออกเครือข่าย

## เรียกจากโมดูล Go

```go
import (
    "context"

    "github.com/perisgate/msrecon/pkg/scraping/nodecheck"
)

func Inspect(ctx context.Context, root string, rules map[string]string) (nodecheck.Report, error) {
    opts := nodecheck.DefaultOptions()
    opts.Roots = []string{root}
    opts.CheckPackage = func(name, version string) string {
        return rules[name+"@"+version]
    }
    return nodecheck.NewScanner(opts).Scan(ctx)
}
```

ใช้ map ที่อ่านอย่างเดียวระหว่างสแกนเพราะ callback อาจทำงานพร้อมกันหลาย goroutine ค่าใน map คือเหตุผลที่ต้องแจ้งเตือน ค่าว่างหมายถึงไม่ตรงกฎ ใช้ `SuspiciousPackages` เพื่อส่งรายชื่อแบบเจาะจง เช่น `@example/pkg` หรือ `@example/pkg@1.2.3` ไม่มีการตีความช่วง semver

- `report.Suspicious()` คืนรายการตรงกฎพร้อม `Package`, `Version`, `Reason`, `Source` และ `Path` ใช้ `json.Marshal(report)` เพื่อส่งรายงานทั้งหมด
- เมื่อ `err != nil` ให้เก็บรายงานบางส่วนไว้และแจ้งว่าตรวจไม่ครบ ตรวจการยกเลิกได้ด้วย `errors.Is(err, context.Canceled)`
- ค่าเริ่มต้นค้นทั้งแคชผู้ใช้และโปรเจกต์ หากต้องการจำกัดขอบเขตให้ตั้ง `opts.Caches = nodecheck.ProjectCacheRoots(root)` หรือปิดการสแกนแคชด้วย `[]nodecheck.CacheRoot{}`
- หากต้องการเฉพาะแคช ใช้ `scanner.ScanCaches(ctx, caches)` แล้วแปลงผลด้วย `nodecheck.NewReport(findings)` ค่า nil ใช้แคชผู้ใช้และ global เท่านั้น
- ตั้ง `IncludeAllPackages = true` เพื่อเก็บรายการแพ็กเกจและรายการอ้างอิงที่ไม่ตรงกฎด้วย ไฟล์ archive และดัชนี pnpm ที่พบจะแสดงในรายงานเต็มเสมอ

## การตีความหลักฐาน

| แหล่ง | ข้อมูลที่อ่าน |
| --- | --- |
| โปรเจกต์และ Yarn Classic | ชื่อโฟลเดอร์และ package.json รวมถึง scoped package และโฟลเดอร์ที่ถูกเปลี่ยนชื่อใน node_modules |
| npm | tar.gz ใน _cacache/content-v2 แม้ดัชนีหาย, URL ของ tarball ใน index-v5, _npx และ node_modules/.package-lock.json |
| Yarn Berry | package.json ภายใน ZIP และ node_modules ใน unplugged |
| pnpm | ไฟล์ JSON ดัชนีแบบ v3 และ v10 และ node_modules ใน virtual store |

รายการ `cache_index` อาจเหลือเพียงข้อมูลอ้างอิง ส่วน `cache_archive` บอกว่าพบไฟล์ในแคช ทั้งสองแบบไม่ยืนยันการติดตั้งหรือรันโค้ด ข้อมูลชื่อและเวอร์ชันอาจถูกปลอมแปลงได้ ตัวสแกนไม่ตรวจลายเซ็นหรือวิเคราะห์ JavaScript และไม่กู้ไฟล์ที่ถูกลบจนไม่เหลือหลักฐาน ไม่รองรับการระบุชื่อจากไฟล์เนื้อหาแยกชิ้นของ pnpm เมื่อดัชนีหาย

กฎออฟไลน์เริ่มต้นครอบคลุมเฉพาะ [chalk 5.6.1](https://github.com/advisories/GHSA-2v46-p5h4-248w), [debug 4.4.2](https://github.com/debug-js/debug/security/advisories/GHSA-4x49-vf9v-38px) และ [axios 1.14.1 กับ 0.30.4](https://github.com/advisories/GHSA-fw8c-xr5c-95f9) ไม่มีการอัปเดตอัตโนมัติ ตั้ง `DisableBuiltins = true` เพื่อใช้เฉพาะกฎของผู้เรียก

อ่าน manifest และดัชนี pnpm ได้สูงสุด 4 MiB ต่อไฟล์ จำกัดการค้นหา manifest ใน tar ที่ 128 MiB หรือ 100,000 รายการ และอ่าน hidden lockfile ได้ถึง 32 MiB ใช้เส้นทางรากที่เชื่อถือได้และหลีกเลี่ยงการเปลี่ยนไฟล์ขณะสแกน
