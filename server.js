// =====================================================================
// MÁY CHỦ RIÊNG — giữ Client Secret. Refresh token được MÃ HÓA rồi lưu
// trong một kho Redis MIỄN PHÍ bên ngoài (Upstash), KHÔNG phụ thuộc cookie
// của từng trình duyệt hay đĩa của Render, nên:
//   - Đăng nhập Google ở bất kỳ thiết bị nào (điện thoại, máy tính khác)
//     cũng được, dữ liệu vẫn nằm ở một chỗ chung.
//   - Dashboard được khóa bằng MẬT KHẨU — chỉ ai biết mật khẩu mới xem/
//     thao tác được, bất kể họ dùng thiết bị gì hay có biết địa chỉ hay không.
//
// Quyền xin (QUYEN bên dưới): CHỈ đọc Gmail (gmail.readonly) và chuyển
// email vào Thùng rác (gmail.modify) — KHÔNG có quyền gửi email.
// gmail.modify KHÔNG xóa vĩnh viễn: email vào Thùng rác vẫn khôi phục
// được trong 30 ngày, giống bấm nút Xóa bình thường trên Gmail.
//
// Cần các biến môi trường trên Render:
//   GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, REDIRECT_URI, FRONTEND_URL
//   SESSION_SECRET            chuỗi ngẫu nhiên dài, dùng để mã hóa dữ liệu
//   DASHBOARD_PASSWORD        mật khẩu bạn tự đặt để vào dashboard
//   UPSTASH_REDIS_REST_URL    lấy từ trang quản trị Upstash (miễn phí)
//   UPSTASH_REDIS_REST_TOKEN  lấy từ trang quản trị Upstash (miễn phí)
//   CAC_FRONTEND_KHAC         TÙY CHỌN — các trang web khác được phép
//                             dùng chung máy chủ này, cách nhau bằng dấu
//                             phẩy. Không đặt thì chỉ FRONTEND_URL dùng được.
//
// NHIỀU TRANG WEB DÙNG CHUNG 1 MÁY CHỦ: web cũ gọi /dang-nhap như trước,
// không cần sửa gì, vẫn nhận kết quả theo đúng format cũ. Web mới gọi
// /dang-nhap?frontend=https://dia-chi-cua-no (địa chỉ đó phải nằm trong
// CAC_FRONTEND_KHAC ở trên, máy chủ KHÔNG tin địa chỉ do trình duyệt tự
// gửi lên nếu nó chưa có trong danh sách). REDIRECT_URI đăng ký trên
// Google Cloud Console KHÔNG cần đổi gì khi thêm frontend mới.
//
// CẢNH BÁO: đây là bản DEMO HỌC TẬP cho một người tự dùng.
// =====================================================================

require("dotenv").config();
const express = require("express");
const crypto = require("crypto");

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

const {
  GOOGLE_CLIENT_ID,
  GOOGLE_CLIENT_SECRET,
  REDIRECT_URI,
  FRONTEND_URL,
  CAC_FRONTEND_KHAC, // tùy chọn: các trang web khác được phép, cách nhau bằng dấu phẩy
  SESSION_SECRET,
  DASHBOARD_PASSWORD,
  UPSTASH_REDIS_REST_URL,
  UPSTASH_REDIS_REST_TOKEN,
  PORT = 3000,
} = process.env;

const SO_EMAIL_HIEN_THI = 20;
const KHO_KEY = "may_chu_gmail_kho"; // một key duy nhất trên Redis, đủ cho demo 1 người dùng

// CHỈ đọc + chuyển vào Thùng rác. Không có quyền gửi (gmail.send) và
// không dùng quyền toàn bộ hộp thư (mail.google.com) để xóa vĩnh viễn.
const QUYEN = [
  "openid",
  "https://www.googleapis.com/auth/userinfo.email",
  "https://www.googleapis.com/auth/userinfo.profile",
  "https://www.googleapis.com/auth/gmail.readonly",
  "https://www.googleapis.com/auth/gmail.modify",
].join(" ");

// ---------------------------------------------------------------------
// Mã hóa / giải mã (AES-256-GCM) — dùng cho cả dữ liệu trên Redis lẫn
// cookie đánh dấu "đã nhập đúng mật khẩu dashboard".
// ---------------------------------------------------------------------
function layKhoa() {
  return crypto.createHash("sha256").update(String(SESSION_SECRET)).digest();
}
function maHoa(text) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", layKhoa(), iv);
  const enc = Buffer.concat([cipher.update(text, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, tag, enc]).toString("base64url");
}
function giaiMa(chuoi) {
  const buf = Buffer.from(chuoi, "base64url");
  const iv = buf.subarray(0, 12);
  const tag = buf.subarray(12, 28);
  const enc = buf.subarray(28);
  const decipher = crypto.createDecipheriv("aes-256-gcm", layKhoa(), iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(enc), decipher.final()]).toString("utf8");
}

// ---------------------------------------------------------------------
// Cookie đơn giản (không chứa dữ liệu nhạy cảm — refresh token nằm ở Redis)
//   dash_ok = đánh dấu trình duyệt này đã nhập đúng mật khẩu dashboard
//   tk_hien = email đang được chọn xem (chỉ là sở thích hiển thị)
// ---------------------------------------------------------------------
function docCookie(req, ten) {
  const raw = req.headers.cookie || "";
  const match = raw.split(";").map((s) => s.trim()).find((s) => s.startsWith(ten + "="));
  return match ? decodeURIComponent(match.split("=").slice(1).join("=")) : null;
}
function datCookie(res, ten, giaTri) {
  res.append(
    "Set-Cookie",
    `${ten}=${encodeURIComponent(giaTri)}; HttpOnly; Secure; Path=/; Max-Age=31536000; SameSite=Lax`
  );
}
function xoaCookie(res, ten) {
  res.append("Set-Cookie", `${ten}=; HttpOnly; Secure; Path=/; Max-Age=0`);
}

// ---------------------------------------------------------------------
// Trang trung gian cho chế độ POPUP: trang này chạy TRÊN ORIGIN CỦA
// MÁY CHỦ (vì nó được Google chuyển về thẳng /oauth2callback, chưa hề
// rời sang origin khác) — nên window.opener.postMessage() gửi đi từ
// đây sẽ có event.origin = origin của máy chủ, đúng như frontend cần
// để xác thực message không bị giả mạo.
// targetOrigin LUÔN là 1 origin cụ thể đã được kiểm tra/cho phép ở
// trên (biến "originDich"), KHÔNG BAO GIỜ dùng "*".
// ---------------------------------------------------------------------
function trangPopupKetQua(originDich, duLieu) {
  const json = JSON.stringify(duLieu).replace(/</g, "\\u003c"); // an toàn khi chèn vào <script>
  return `<!DOCTYPE html><html lang="vi"><head><meta charset="UTF-8">
<title>Đang hoàn tất đăng nhập…</title></head>
<body>
<p style="font-family:Arial, sans-serif; text-align:center; margin-top:60px; color:#555">
  Đang hoàn tất đăng nhập, cửa sổ này sẽ tự đóng…
</p>
<script>
(function () {
  var ketQua = ${json};
  try {
    if (window.opener) {
      window.opener.postMessage(ketQua, ${JSON.stringify(originDich)});
    }
  } catch (e) {
    // không làm gì thêm — người dùng vẫn có thể tự đóng tay cửa sổ này
  }
  window.close();
})();
</script>
</body></html>`;
}

// ---------------------------------------------------------------------
// NHIỀU TRANG WEB (frontend) DÙNG CHUNG MỘT MÁY CHỦ NÀY.
//
// FRONTEND_URL vẫn là trang mặc định/cũ — KHÔNG đổi gì, web cũ gọi
// GET /dang-nhap như trước là xong, vẫn được đưa về đúng format cũ:
//   ?ket_qua=thanh_cong&ten=...&email=...
//   ?ket_qua=loi&ly_do=...
//
// Muốn thêm trang khác: ghi địa chỉ của nó vào biến môi trường
// CAC_FRONTEND_KHAC (cách nhau bằng dấu phẩy), ví dụ:
//   CAC_FRONTEND_KHAC=https://trang-web-thu-2.netlify.app,https://trang-khac.com
// Trang mới gọi: GET /dang-nhap?frontend=https://trang-web-thu-2.netlify.app
//
// Máy chủ KHÔNG tin bất kỳ "frontend" nào gửi lên nếu nó chưa nằm sẵn
// trong danh sách trên — chỉ origin (protocol+host) được so khớp, không
// quan tâm path/query khách gửi kèm. Nếu không khớp, máy chủ âm thầm
// dùng lại FRONTEND_URL mặc định (không báo lỗi, không redirect bừa).
// ---------------------------------------------------------------------
function chuanHoaOrigin(diaChi) {
  try {
    return new URL(diaChi).origin; // chỉ giữ protocol+host(:port), bỏ path/query
  } catch {
    return null;
  }
}
function layDanhSachFrontendChoPhep() {
  const ds = [chuanHoaOrigin(FRONTEND_URL)];
  (CAC_FRONTEND_KHAC || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean)
    .forEach((s) => ds.push(chuanHoaOrigin(s)));
  return ds.filter(Boolean);
}

// ---------------------------------------------------------------------
// Kho dữ liệu dùng chung, lưu trên Upstash Redis (REST API, miễn phí).
// Giá trị được mã hóa trước khi gửi lên Redis.
// Cấu trúc sau khi giải mã: { "email@gmail.com": { ten, refresh_token } }
// ---------------------------------------------------------------------
async function docKhoChung() {
  if (!UPSTASH_REDIS_REST_URL || !UPSTASH_REDIS_REST_TOKEN) return {};
  try {
    const r = await fetch(`${UPSTASH_REDIS_REST_URL}/get/${KHO_KEY}`, {
      headers: { Authorization: `Bearer ${UPSTASH_REDIS_REST_TOKEN}` },
    });
    const data = await r.json();
    if (!data || !data.result) return {};
    const kho = JSON.parse(giaiMa(data.result));
    return kho && typeof kho === "object" ? kho : {};
  } catch {
    return {}; // Upstash chưa cấu hình đúng, hoặc lỗi mạng tạm thời
  }
}
async function ghiKhoChung(kho) {
  const maHoaChuoi = maHoa(JSON.stringify(kho));
  await fetch(`${UPSTASH_REDIS_REST_URL}/set/${KHO_KEY}`, {
    method: "POST",
    headers: { Authorization: `Bearer ${UPSTASH_REDIS_REST_TOKEN}` },
    body: maHoaChuoi,
  });
}

function kiemTraCauHinh(res) {
  const thieu = [];
  if (!GOOGLE_CLIENT_ID) thieu.push("GOOGLE_CLIENT_ID");
  if (!GOOGLE_CLIENT_SECRET) thieu.push("GOOGLE_CLIENT_SECRET");
  if (!REDIRECT_URI) thieu.push("REDIRECT_URI");
  if (!SESSION_SECRET) thieu.push("SESSION_SECRET");
  if (!DASHBOARD_PASSWORD) thieu.push("DASHBOARD_PASSWORD");
  if (!UPSTASH_REDIS_REST_URL) thieu.push("UPSTASH_REDIS_REST_URL");
  if (!UPSTASH_REDIS_REST_TOKEN) thieu.push("UPSTASH_REDIS_REST_TOKEN");
  if (thieu.length) {
    res.status(500).send("Máy chủ chưa được cấu hình đủ. Thiếu biến môi trường: " + thieu.join(", "));
    return false;
  }
  return true;
}

// =====================================================================
// Mật khẩu dashboard — tách biệt hoàn toàn với việc đăng nhập Google.
// /dang-nhap và /oauth2callback KHÔNG cần mật khẩu này, để bạn có thể
// hoàn tất đăng nhập Google từ bất kỳ thiết bị nào. Mật khẩu chỉ chặn
// việc XEM / THAO TÁC trên dashboard (đọc, xóa, quản lý tài khoản).
// =====================================================================
function daXacThucDashboard(req) {
  const cookie = docCookie(req, "dash_ok");
  if (!cookie) return false;
  try {
    return giaiMa(cookie) === "da-xac-thuc";
  } catch {
    return false;
  }
}

app.get("/dang-nhap-dashboard", (req, res) => {
  if (!kiemTraCauHinh(res)) return;
  const loi = req.query.loi === "1";
  res.send(`<!DOCTYPE html><html lang="vi"><head><meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Nhập mật khẩu dashboard</title></head>
    <body style="font-family:Arial;max-width:380px;margin:80px auto;text-align:center">
    <h2>🔒 Dashboard được khóa</h2>
    ${loi ? '<p style="color:#b3261e">Sai mật khẩu, thử lại.</p>' : ""}
    <form method="POST" action="/dang-nhap-dashboard">
      <input type="password" name="mat_khau" placeholder="Mật khẩu" autofocus
        style="padding:10px;width:100%;box-sizing:border-box;border:1px solid #ccc;border-radius:6px;margin-bottom:10px">
      <button style="padding:10px 20px;background:#1a73e8;color:#fff;border:0;border-radius:6px;cursor:pointer">Vào dashboard</button>
    </form>
    </body></html>`);
});

app.post("/dang-nhap-dashboard", (req, res) => {
  if (!kiemTraCauHinh(res)) return;
  const { mat_khau } = req.body;
  if (mat_khau && mat_khau === DASHBOARD_PASSWORD) {
    datCookie(res, "dash_ok", maHoa("da-xac-thuc"));
    return res.redirect("/");
  }
  res.redirect("/dang-nhap-dashboard?loi=1");
});

app.get("/dang-xuat-dashboard", (req, res) => {
  xoaCookie(res, "dash_ok");
  res.redirect("/dang-nhap-dashboard");
});

// Chặn mọi route dashboard/API phía dưới nếu chưa nhập đúng mật khẩu.
function yeuCauMatKhau(req, res, next) {
  if (daXacThucDashboard(req)) return next();
  if (req.path.startsWith("/api/")) {
    return res.status(401).json({ loi: "Chưa xác thực mật khẩu dashboard" });
  }
  res.redirect("/dang-nhap-dashboard");
}

// =====================================================================
// /dang-nhap — đưa khách sang Google. KHÔNG yêu cầu mật khẩu dashboard,
// để bạn đăng nhập Google được từ điện thoại hay bất kỳ trình duyệt nào.
//
// ?frontend=... (tùy chọn): trang web nào muốn nhận lại kết quả đăng
// nhập. CHỈ được chấp nhận nếu nó đã có sẵn trong danh sách cho phép
// (FRONTEND_URL + CAC_FRONTEND_KHAC) — không có/không khớp thì dùng
// FRONTEND_URL mặc định, giữ đúng hành vi cũ cho web cũ.
//
// "state" được tạo ở đây: một chuỗi ngẫu nhiên + tên frontend đã chọn,
// MÃ HÓA lại rồi (1) gửi cho Google, (2) lưu thêm 1 bản vào cookie
// ngắn hạn. Khi Google gọi về /oauth2callback, hai bản này phải khớp
// nhau mới được tin — đây chính là cách chống CSRF (ai đó không thể
// tự dựng một request /oauth2callback giả, vì không có cookie thật
// của trình duyệt bạn đang dùng để đăng nhập).
//
// Lưu ý: route này tên là "/dang-nhap". Nếu trang web mới của bạn gọi
// "/auth/google" (tên hay gặp trong các mẫu code tiếng Anh) mà chưa đổi
// sang "/dang-nhap", bạn sẽ thấy lỗi "Cannot GET /auth/google" — vì máy
// chủ này chưa từng có route đó. Bên dưới có thêm 1 route thay thế
// "/auth/google" trỏ thẳng vào đúng luồng xử lý của "/dang-nhap" (không
// phải 2 luồng khác nhau), để bạn không phải sửa code web mới nếu nó
// đã trót gọi tên đó.
// =====================================================================
// ?che_do=popup : frontend mở route này trong 1 CỬA SỔ POPUP (window.open),
// không phải chuyển hướng cả trang. Dùng cho site mới đợi kết quả qua
// window.postMessage thay vì ?ket_qua=... trên URL. Không truyền thì mặc
// định vẫn là kiểu cũ (chuyển hướng cả trang) — web cũ không bị ảnh hưởng.
// ?client_state=... : một chuỗi do chính frontend tự sinh ra, máy chủ chỉ
// giữ nguyên và trả lại y hệt trong kết quả popup (không đọc/không hiểu
// nội dung của nó) — để frontend tự đối chiếu đúng phiên đăng nhập của nó.
function xuLyDangNhap(req, res) {
  if (!kiemTraCauHinh(res)) return;

  const dsChoPhep = layDanhSachFrontendChoPhep();
  const ycFrontend = chuanHoaOrigin(req.query.frontend || "");
  const frontend = ycFrontend && dsChoPhep.includes(ycFrontend) ? ycFrontend : chuanHoaOrigin(FRONTEND_URL);
  const cheDo = req.query.che_do === "popup" ? "popup" : "chuyen_huong";
  const clientState = String(req.query.client_state || "").slice(0, 500);

  const state = maHoa(
    JSON.stringify({
      frontend,
      cheDo,
      clientState,
      nonce: crypto.randomBytes(16).toString("base64url"),
    })
  );
  // Cookie "state" chỉ sống 10 phút — đủ thời gian đăng nhập Google, dùng xong là xóa.
  res.append(
    "Set-Cookie",
    `oauth_state=${encodeURIComponent(state)}; HttpOnly; Secure; Path=/; Max-Age=600; SameSite=Lax`
  );

  const url = new URL("https://accounts.google.com/o/oauth2/v2/auth");
  url.searchParams.set("client_id", GOOGLE_CLIENT_ID);
  url.searchParams.set("redirect_uri", REDIRECT_URI);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("scope", QUYEN);
  url.searchParams.set("access_type", "offline");
  url.searchParams.set("prompt", "consent select_account");
  url.searchParams.set("state", state);

  res.redirect(url.toString());
}

app.get("/dang-nhap", xuLyDangNhap);
app.get("/auth/google", xuLyDangNhap); // bí danh, xử lý y hệt "/dang-nhap"

// =====================================================================
// /oauth2callback — Google gọi về đây kèm ?code=...&state=...
//
// REDIRECT_URI (địa chỉ callback đăng ký trên Google Cloud Console) là
// CỐ ĐỊNH, chỉ trỏ về CHÍNH route này — nó không liên quan gì đến việc
// có bao nhiêu trang frontend đang dùng chung máy chủ. Vì vậy KHÔNG cần
// (và không nên) đổi gì trên Google Cloud Console khi thêm frontend mới.
// "Trang web nào sẽ nhận lại kết quả" là việc máy chủ tự xử lý nội bộ
// bằng "state" ở dưới đây, không phải việc của Google.
// =====================================================================
app.get("/oauth2callback", async (req, res) => {
  if (!kiemTraCauHinh(res)) return;

  // --- Xác định trang web cần quay về + chống giả mạo (CSRF) bằng "state" ---
  // state do chính máy chủ tạo ra ở bước /dang-nhap, lưu 1 bản trong cookie
  // ngắn hạn (oauth_state) và 1 bản gửi cho Google. Google trả state đó về
  // nguyên vẹn qua query string. Hai bản PHẢI khớp nhau; nếu không, đây có
  // thể là ai đó tự bịa request gọi vào /oauth2callback (không đi qua
  // /dang-nhap thật của bạn) nên máy chủ không tin whatever "frontend" họ
  // muốn mình trỏ tới.
  const stateCookie = docCookie(req, "oauth_state");
  xoaCookie(res, "oauth_state"); // dùng 1 lần là xóa, không cho tái sử dụng

  const stateHopLe = !!(stateCookie && req.query.state && stateCookie === req.query.state);

  let frontend = chuanHoaOrigin(FRONTEND_URL); // mặc định an toàn khi có nghi vấn
  let cheDo = "chuyen_huong"; // mặc định giữ hành vi cũ (chuyển hướng cả trang)
  let clientState = "";
  if (stateHopLe) {
    try {
      const thongTin = JSON.parse(giaiMa(req.query.state));
      const dsChoPhep = layDanhSachFrontendChoPhep();
      // Kiểm tra lại LẦN NỮA với danh sách cho phép hiện tại của máy chủ —
      // phòng trường hợp bạn vừa gỡ một frontend ra khỏi CAC_FRONTEND_KHAC
      // trong lúc link đăng nhập cũ vẫn đang được dùng dở.
      if (thongTin && thongTin.frontend && dsChoPhep.includes(thongTin.frontend)) {
        frontend = thongTin.frontend;
      }
      if (thongTin && thongTin.cheDo === "popup") cheDo = "popup";
      if (thongTin && typeof thongTin.clientState === "string") clientState = thongTin.clientState;
    } catch {
      // state hỏng hoặc không giải mã được -> bỏ qua, giữ giá trị mặc định ở trên
    }
  }

  // Trả kết quả theo đúng "giao thức" mà bước /dang-nhap đã chọn cho phiên
  // này: popup (window.postMessage rồi tự đóng) hoặc chuyển hướng cả
  // trang (?ket_qua=...) như bản cũ — không trộn lẫn 2 kiểu.
  function traLoi(ok, { ten, email, loi, profileGoc } = {}) {
    if (cheDo === "popup") {
      return res.status(200).send(
        trangPopupKetQua(frontend, {
          type: "DEMO_GOOGLE_OAUTH_RESULT",
          ok,
          client_state: clientState,
          ...(ok
            ? {
                profile: {
                  sub: (profileGoc && profileGoc.sub) || "",
                  email: (profileGoc && profileGoc.email) || email || "",
                  email_verified: !!(profileGoc && profileGoc.email_verified),
                  name: (profileGoc && profileGoc.name) || ten || "",
                  picture: (profileGoc && profileGoc.picture) || "",
                },
              }
            : { error: loi || "Đăng nhập thất bại" }),
        })
      );
    }
    return ok
      ? res.redirect(
          `${frontend}/?ket_qua=thanh_cong&ten=${encodeURIComponent(ten)}&email=${encodeURIComponent(email)}`
        )
      : res.redirect(`${frontend}/?ket_qua=loi&ly_do=${encodeURIComponent(loi)}`);
  }

  const { code, error } = req.query;
  if (error) {
    return traLoi(false, { loi: "Khách từ chối hoặc có lỗi: " + error });
  }
  if (!code) {
    return traLoi(false, { loi: "Thiếu mã code" });
  }
  if (!stateHopLe) {
    // Không có state hợp lệ => không xác định được chắc chắn đây là phiên
    // popup hay không, nên KHÔNG postMessage (không có origin nào được
    // xác thực để tin) — trả lỗi theo kiểu chuyển hướng mặc định cho an toàn.
    return res.redirect(
      `${frontend}/?ket_qua=loi&ly_do=${encodeURIComponent("State không khớp, có thể là yêu cầu không hợp lệ — hãy đăng nhập lại")}`
    );
  }

  try {
    const tokenRes = await fetch("https://oauth2.googleapis.com/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        code,
        client_id: GOOGLE_CLIENT_ID,
        client_secret: GOOGLE_CLIENT_SECRET,
        redirect_uri: REDIRECT_URI,
        grant_type: "authorization_code",
      }),
    });
    const token = await tokenRes.json();
    if (!tokenRes.ok) {
      throw new Error(token.error_description || token.error || "Đổi mã thất bại");
    }

    const u = await (
      await fetch("https://www.googleapis.com/oauth2/v3/userinfo", {
        headers: { Authorization: "Bearer " + token.access_token },
      })
    ).json();

    const kho = await docKhoChung();
    const cu = kho[u.email] || {};
    kho[u.email] = {
      ten: u.name,
      refresh_token: token.refresh_token || cu.refresh_token || null,
    };
    await ghiKhoChung(kho);

    traLoi(true, { ten: u.name, email: u.email, profileGoc: u });
  } catch (e) {
    traLoi(false, { loi: e.message });
  }
});

// =====================================================================
// Đổi refresh_token lấy access_token mới (sống ~1 giờ)
// =====================================================================
async function layAccessTokenMoi(refresh_token) {
  const r = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: GOOGLE_CLIENT_ID,
      client_secret: GOOGLE_CLIENT_SECRET,
      refresh_token,
      grant_type: "refresh_token",
    }),
  });
  const data = await r.json();
  if (!r.ok) {
    throw new Error(data.error_description || data.error || "Không làm mới được thẻ truy cập");
  }
  return data.access_token;
}

async function layTaiKhoanDangXem(req) {
  const kho = await docKhoChung();
  let email = docCookie(req, "tk_hien");
  if (!email || !kho[email] || !kho[email].refresh_token) {
    email = Object.keys(kho).find((e) => kho[e] && kho[e].refresh_token);
  }
  if (!email) return null;
  return { email, ...kho[email] };
}

// =====================================================================
// Dashboard — mọi route từ đây trở xuống (trừ /dang-nhap, /oauth2callback,
// /dang-nhap-dashboard) đều đi qua "yeuCauMatKhau" ở trên.
// =====================================================================
app.get("/", yeuCauMatKhau, async (req, res) => {
  if (!kiemTraCauHinh(res)) return;

  const kho = await docKhoChung();
  const dsHopLe = Object.keys(kho).filter((e) => kho[e] && kho[e].refresh_token);

  if (dsHopLe.length === 0) {
    return res.send(`<!DOCTYPE html><html lang="vi"><head><meta charset="UTF-8">
      <title>Máy chủ Gmail demo</title></head>
      <body style="font-family:Arial;max-width:520px;margin:60px auto;text-align:center">
      <h2>Máy chủ chưa thấy tài khoản nào</h2>
      <p><a href="/dang-nhap">Bấm vào đây để đăng nhập bằng Google</a></p>
      <p style="font-size:13px;color:#999">Có thể đăng nhập từ bất kỳ thiết bị nào, dữ liệu vẫn hiện ở đây.</p>
      <p><a href="/dang-xuat-dashboard" style="font-size:13px">Đăng xuất dashboard</a></p>
      </body></html>`);
  }

  const nd = await layTaiKhoanDangXem(req);
  if (nd) datCookie(res, "tk_hien", nd.email);

  res.send(renderDashboard(nd, dsHopLe.map((e) => ({ email: e, ...kho[e] }))));
});

function renderDashboard(nd, dsTaiKhoan) {
  const thanhChuyenDoi = dsTaiKhoan
    .map((tk) => {
      const dangChon = nd && tk.email === nd.email;
      return `<span class="the-tk ${dangChon ? "dang-chon" : ""}">
        <a href="/chon-tai-khoan?email=${encodeURIComponent(tk.email)}">${esc(tk.ten || tk.email)}</a>
        <a class="go" href="#" onclick="return goTaiKhoan('${esc(tk.email)}')" title="Gỡ tài khoản này">✕</a>
      </span>`;
    })
    .join("");

  return `<!DOCTYPE html>
<html lang="vi"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Dashboard${nd ? " — " + esc(nd.email) : ""}</title>
<style>
  * { box-sizing: border-box; }
  body { margin:0; font-family: Arial, sans-serif; background:#f4f6fb; color:#222; }
  header { background:#202124; color:#fff; padding:14px 20px; display:flex; justify-content:space-between; align-items:center; }
  header a { color:#bbb; font-size:13px; }
  .thanh-tk { background:#fff; padding:10px 20px; display:flex; gap:10px; flex-wrap:wrap;
              align-items:center; border-bottom:1px solid #ddd; }
  .the-tk { background:#f1f3f4; border-radius:16px; padding:4px 6px 4px 12px; font-size:13px;
            display:inline-flex; align-items:center; gap:6px; }
  .the-tk a { color:#333; text-decoration:none; }
  .the-tk.dang-chon { background:#d2e3fc; font-weight:bold; }
  .the-tk .go { color:#b3261e; font-weight:bold; padding:0 6px; }
  .nut-them { font-size:13px; color:#1a73e8; text-decoration:none; }
  .thanh-nut { background:#fff; padding:10px 20px; display:flex; gap:10px; flex-wrap:wrap;
               border-bottom:1px solid #ddd; }
  .nut { background:#f1f3f4; border:1px solid #ccc; border-radius:6px; padding:8px 14px;
         font-size:14px; cursor:pointer; }
  .nut.chinh { background:#1a73e8; color:#fff; border-color:#1a73e8; }
  .nut.nguy-hiem { background:#fdecea; border-color:#f3b4ad; color:#8a2318; }
  main { max-width:900px; margin:20px auto; padding:0 16px; }
  .the { background:#fff; border-radius:10px; padding:16px; margin-bottom:16px;
         box-shadow:0 1px 6px rgba(0,0,0,.08); }
  table { width:100%; border-collapse:collapse; }
  th,td { text-align:left; padding:8px; border-bottom:1px solid #eee; font-size:14px; vertical-align:top; }
  tr.dong-mail { cursor:pointer; }
  tr.dong-mail:hover { background:#f8f9fa; }
  tr.da-xoa { opacity:.4; }
  tr.da-xoa td { text-decoration:line-through; }
  .nut-xoa { background:none; border:0; cursor:pointer; font-size:15px; padding:2px 6px; }
  input, textarea { width:100%; padding:8px; margin-bottom:8px; border:1px solid #ccc;
                    border-radius:6px; font-family:inherit; }
  textarea { min-height:100px; }
  .trang-thai { background:#fffbea; border:1px solid #f0d878; }
  .noi-dung-thu { white-space:pre-wrap; font-size:14px; line-height:1.5; background:#fafafa;
                  padding:12px; border-radius:6px; max-height:400px; overflow:auto; }
</style></head>
<body>
<header>
  <div><b>Gmail demo</b> — tài khoản đang xem: ${nd ? esc(nd.email) : "(chưa chọn)"}</div>
  <a href="/dang-xuat-dashboard">Đăng xuất dashboard</a>
</header>

<div class="thanh-tk">
  ${thanhChuyenDoi}
  <a class="nut-them" href="/dang-nhap">➕ Thêm tài khoản khác (đăng nhập ở thiết bị nào cũng được)</a>
</div>

<div class="thanh-nut">
  <button class="nut chinh" onclick="layThongTin()">👤 Get Info</button>
  <button class="nut chinh" onclick="layDanhSachMail()">📧 List Mail (${SO_EMAIL_HIEN_THI})</button>
</div>

<main>
  <div class="the trang-thai">
    <b>Trạng thái:</b> <span id="trang-thai">
      Sẵn sàng. Dữ liệu tài khoản nằm ở máy chủ, dùng được từ bất kỳ trình duyệt nào đã nhập đúng mật khẩu dashboard.
      Quyền hiện có: chỉ đọc và chuyển vào Thùng rác — không gửi được email.
    </span>
  </div>

  <div class="the" id="the-info" style="display:none"><h3>Thông tin</h3><div id="noi-dung-info"></div></div>

  <div class="the" id="the-list" style="display:none">
    <h3>${SO_EMAIL_HIEN_THI} email gần nhất</h3>
    <p style="font-size:13px;color:#777">Bấm vào dòng để xem nội dung đầy đủ. Bấm 🗑️ để chuyển email đó vào Thùng rác (còn khôi phục được trong Gmail, không mất vĩnh viễn).</p>
    <table><thead><tr><th>Tiêu đề</th><th>Người gửi</th><th>Ngày</th><th></th></tr></thead>
    <tbody id="bang-mail"></tbody></table>
  </div>

  <div class="the" id="the-noi-dung" style="display:none">
    <h3 id="noi-dung-tieu-de"></h3>
    <p style="font-size:13px;color:#777" id="noi-dung-meta"></p>
    <div class="noi-dung-thu" id="noi-dung-than"></div>
    <p>
      <button class="nut nguy-hiem" id="nut-xoa-noi-dung" onclick="xoaTuNoiDung()">🗑️ Xóa (vào Thùng rác)</button>
      <button class="nut" onclick="document.getElementById('the-noi-dung').style.display='none'">Đóng</button>
    </p>
  </div>
</main>

<script>
function esc(s){return String(s||"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));}
function batTrangThai(msg){document.getElementById("trang-thai").textContent = msg;}
let idDangXem = null;

async function layThongTin(){
  batTrangThai("Đang hỏi máy chủ thông tin tài khoản...");
  const r = await fetch("/api/thong-tin"); const u = await r.json();
  document.getElementById("the-info").style.display="block";
  document.getElementById("noi-dung-info").innerHTML = "<b>"+esc(u.ten)+"</b><br>"+esc(u.email);
  batTrangThai("Xong.");
}

async function layDanhSachMail(){
  batTrangThai("Máy chủ đang tự làm mới thẻ truy cập rồi gọi Gmail API...");
  const r = await fetch("/api/list-mail");
  const bang = document.getElementById("bang-mail");
  document.getElementById("the-list").style.display="block";
  if(!r.ok){ bang.innerHTML="<tr><td colspan=4>Lỗi: "+esc((await r.json()).loi||r.status)+"</td></tr>"; return; }
  const ds = await r.json();
  bang.innerHTML = ds.length? "" : "<tr><td colspan=4>Không có email nào.</td></tr>";
  ds.forEach(e=>{
    bang.innerHTML += "<tr class='dong-mail' id='dong-"+e.id+"'>"+
      "<td onclick=\\"xemNoiDung('"+e.id+"')\\">"+esc(e.subject)+"</td>"+
      "<td onclick=\\"xemNoiDung('"+e.id+"')\\">"+esc(e.from)+"</td>"+
      "<td onclick=\\"xemNoiDung('"+e.id+"')\\">"+esc(e.date)+"</td>"+
      "<td><button class='nut-xoa' title='Chuyển vào Thùng rác' onclick=\\"event.stopPropagation();xoaThu('"+e.id+"')\\">🗑️</button></td></tr>";
  });
  batTrangThai("Đã đọc xong.");
}

async function xemNoiDung(id){
  batTrangThai("Đang tải nội dung đầy đủ của email...");
  const r = await fetch("/api/doc-mail?id="+encodeURIComponent(id));
  const kq = await r.json();
  idDangXem = id;
  document.getElementById("the-noi-dung").style.display="block";
  if(!r.ok){
    document.getElementById("noi-dung-tieu-de").textContent = "Lỗi";
    document.getElementById("noi-dung-meta").textContent = "";
    document.getElementById("noi-dung-than").textContent = kq.loi || r.status;
    return;
  }
  document.getElementById("noi-dung-tieu-de").textContent = kq.subject;
  document.getElementById("noi-dung-meta").textContent = kq.from + " — " + kq.date;
  document.getElementById("noi-dung-than").textContent = kq.body +
    (kq.bi_cat ? "\\n\\n[... nội dung dài, đã cắt bớt ...]" : "");
  batTrangThai("Đã đọc xong nội dung.");
}

async function xoaThu(id){
  if(!confirm("Chuyển email này vào Thùng rác? (vẫn khôi phục được trong Gmail trong 30 ngày)")) return;
  batTrangThai("Đang chuyển email vào Thùng rác...");
  const r = await fetch("/api/xoa-mail", { method:"POST", headers:{"Content-Type":"application/json"},
    body: JSON.stringify({id}) });
  const kq = await r.json();
  if(!r.ok){ batTrangThai("❌ Lỗi: " + kq.loi); return; }
  const dong = document.getElementById("dong-"+id);
  if(dong){ dong.classList.add("da-xoa"); dong.querySelector(".nut-xoa").disabled = true; }
  batTrangThai("✅ Đã chuyển vào Thùng rác.");
}

async function xoaTuNoiDung(){
  if(!idDangXem) return;
  await xoaThu(idDangXem);
  document.getElementById("the-noi-dung").style.display="none";
}

function goTaiKhoan(email){
  if(!confirm("Gỡ hẳn tài khoản "+email+"? Máy chủ sẽ thu hồi quyền và xóa dữ liệu lưu của tài khoản này.")) return false;
  location.href = "/go-tai-khoan?email="+encodeURIComponent(email);
  return false;
}
</script>
</body></html>`;
}

// Chuyển tài khoản đang xem
app.get("/chon-tai-khoan", yeuCauMatKhau, async (req, res) => {
  const { email } = req.query;
  const kho = await docKhoChung();
  if (email && kho[email]) datCookie(res, "tk_hien", email);
  res.redirect("/");
});

// Gỡ hẳn một tài khoản: thu hồi quyền ở Google + xóa khỏi kho chung
app.get("/go-tai-khoan", yeuCauMatKhau, async (req, res) => {
  const { email } = req.query;
  const kho = await docKhoChung();
  const banGhi = kho[email];

  if (banGhi && banGhi.refresh_token) {
    try {
      await fetch("https://oauth2.googleapis.com/revoke", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ token: banGhi.refresh_token }),
      });
    } catch {
      // thu hồi thất bại vẫn xóa khỏi kho
    }
  }

  delete kho[email];
  await ghiKhoChung(kho);

  if (docCookie(req, "tk_hien") === email) xoaCookie(res, "tk_hien");

  res.redirect("/");
});

// =====================================================================
// API dùng refresh_token để gọi Gmail — tất cả đều yêu cầu mật khẩu dashboard
// =====================================================================
app.get("/api/thong-tin", yeuCauMatKhau, async (req, res) => {
  const nd = await layTaiKhoanDangXem(req);
  if (!nd) return res.status(401).json({ loi: "Chưa chọn tài khoản nào" });
  res.json({ ten: nd.ten, email: nd.email });
});

app.get("/api/list-mail", yeuCauMatKhau, async (req, res) => {
  const nd = await layTaiKhoanDangXem(req);
  if (!nd) return res.status(401).json({ loi: "Chưa chọn tài khoản nào" });

  try {
    const accessToken = await layAccessTokenMoi(nd.refresh_token);
    const ds = await (
      await fetch(
        `https://gmail.googleapis.com/gmail/v1/users/me/messages?maxResults=${SO_EMAIL_HIEN_THI}`,
        { headers: { Authorization: "Bearer " + accessToken } }
      )
    ).json();

    if (!ds.messages) return res.json([]);

    const ketQua = await Promise.all(
      ds.messages.map(async (m) => {
        const ct = await (
          await fetch(
            `https://gmail.googleapis.com/gmail/v1/users/me/messages/${m.id}?format=metadata&metadataHeaders=Subject&metadataHeaders=From&metadataHeaders=Date`,
            { headers: { Authorization: "Bearer " + accessToken } }
          )
        ).json();
        const h = {};
        (ct.payload?.headers || []).forEach((x) => (h[x.name] = x.value));
        return {
          id: m.id,
          subject: h.Subject || "(không có tiêu đề)",
          from: h.From || "",
          date: h.Date || "",
        };
      })
    );
    res.json(ketQua);
  } catch (e) {
    res.status(500).json({ loi: e.message });
  }
});

function giaiMaBase64Url(str) {
  if (!str) return "";
  const chuan = str.replace(/-/g, "+").replace(/_/g, "/");
  return Buffer.from(chuan, "base64").toString("utf8");
}

function timPhanNoiDung(payload) {
  if (!payload) return null;
  if ((payload.mimeType === "text/plain" || payload.mimeType === "text/html") && payload.body?.data) {
    return { kieu: payload.mimeType, data: payload.body.data };
  }
  if (payload.parts && payload.parts.length) {
    for (const p of payload.parts) {
      const r = timPhanNoiDung(p);
      if (r && r.kieu === "text/plain") return r;
    }
    for (const p of payload.parts) {
      const r = timPhanNoiDung(p);
      if (r) return r;
    }
  }
  return null;
}

function boThangHTML(html) {
  return html
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<\/p>/gi, "\n\n")
    .replace(/<[^>]+>/g, " ")
    .replace(/&nbsp;/g, " ")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/[ \t]+/g, " ")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

const GIOI_HAN_KY_TU = 8000;

app.get("/api/doc-mail", yeuCauMatKhau, async (req, res) => {
  const nd = await layTaiKhoanDangXem(req);
  if (!nd) return res.status(401).json({ loi: "Chưa chọn tài khoản nào" });

  const { id } = req.query;
  if (!id) return res.status(400).json({ loi: "Thiếu id email" });

  try {
    const accessToken = await layAccessTokenMoi(nd.refresh_token);
    const ct = await (
      await fetch(
        `https://gmail.googleapis.com/gmail/v1/users/me/messages/${encodeURIComponent(id)}?format=full`,
        { headers: { Authorization: "Bearer " + accessToken } }
      )
    ).json();

    const h = {};
    (ct.payload?.headers || []).forEach((x) => (h[x.name] = x.value));

    const phan = timPhanNoiDung(ct.payload);
    let noiDung = "(Không đọc được nội dung email này — có thể chỉ có ảnh hoặc file đính kèm.)";
    if (phan) {
      const chuGoc = giaiMaBase64Url(phan.data);
      noiDung = phan.kieu === "text/html" ? boThangHTML(chuGoc) : chuGoc;
    }

    const biCat = noiDung.length > GIOI_HAN_KY_TU;
    if (biCat) noiDung = noiDung.slice(0, GIOI_HAN_KY_TU);

    res.json({
      subject: h.Subject || "(không có tiêu đề)",
      from: h.From || "",
      date: h.Date || "",
      body: noiDung,
      bi_cat: biCat,
    });
  } catch (e) {
    res.status(500).json({ loi: e.message });
  }
});

// Chuyển một email vào Thùng rác (messages.trash) — KHÔNG xóa vĩnh viễn,
// vẫn khôi phục được trong Gmail (giống bấm nút Xóa bình thường).
app.post("/api/xoa-mail", yeuCauMatKhau, async (req, res) => {
  const nd = await layTaiKhoanDangXem(req);
  if (!nd) return res.status(401).json({ loi: "Chưa chọn tài khoản nào" });

  const { id } = req.body;
  if (!id) return res.status(400).json({ loi: "Thiếu id email" });

  try {
    const accessToken = await layAccessTokenMoi(nd.refresh_token);
    const r = await fetch(
      `https://gmail.googleapis.com/gmail/v1/users/me/messages/${encodeURIComponent(id)}/trash`,
      { method: "POST", headers: { Authorization: "Bearer " + accessToken } }
    );
    if (!r.ok) {
      const loi = await r.json().catch(() => ({}));
      return res.status(500).json({ loi: loi.error?.message || r.status });
    }
    res.json({ ok: true });
  } catch (e) {
    res.status(500).json({ loi: e.message });
  }
});

function esc(s) {
  return String(s || "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

app.listen(PORT, () => {
  console.log(`Máy chủ đang chạy ở cổng ${PORT}`);
});
