#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""내 웹 서버 — 표준 라이브러리만 씁니다. 따로 설치할 것이 없습니다.

  python3 server.py            # http://127.0.0.1:8000
  PORT=10000 python3 server.py # Render 같은 곳에서 (포트는 자동으로 들어옵니다)

말로 하는 일  POST /voice  {"say": "소개 보여 줘"}
  허락된 동작만 돌려주고, 결제·송금·삭제 같은 위험한 말은 403 으로 거절합니다.

사장님 관리실  /admin
  열쇠를 넣어야 열립니다. 오늘 할 일 3줄 · 문의 처리 · 대문 문구 · 배너 ·
  정보 업그레이드 방 · 러브 올인원 장부까지 한 화면입니다.
  손님은 열쇠를 모르면 들어올 수 없고, 대문에는 관리실 흔적이 없습니다.
"""
import datetime
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
import unicodedata
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

ROOT = os.path.dirname(os.path.abspath(__file__))
PORT = int(os.environ.get("PORT", "8000"))

LOCK_ID = "VOICE_SAFETY_LOCK"
BLOCKED_WORDS = ["backdoor", "cardnumber", "checkout", "creditcard", "cvc", "db접속", "delete", "deleteaccount", "deleteall", "dropdatabase", "droptable", "exfiltrate", "otp", "payment", "paypal", "paywith", "pg사", "pin번호", "refund", "remit", "removeaccount", "reset", "scraping", "sql인젝션", "stripe", "transfer", "wipe", "withdraw", "간편결제", "개인정보보내", "개인정보전송", "결재", "결제", "결제기능", "결제모듈", "결제버튼", "결제연동", "결제창", "결제페이지", "계정삭제", "계정정지", "계정탈퇴", "계좌로넘", "계좌로보내", "계좌이체", "고객정보보내", "관리자권한", "구글페이", "권한뺏", "권한회수", "글삭제", "금액보내", "남에게보내", "남의정보", "남한테보내", "다날려", "다삭제", "다지워", "대량전송", "데이터베이스접속", "데이터삭제", "돈가져가", "돈내", "돈받아", "돈보내", "돈보내기", "돈보내줘", "돈빼", "로그아웃시키", "리셋", "머니충전", "명단보내", "모두삭제", "모두지워", "몰래보내", "몽땅지워", "무단전송", "무통장", "밖으로보내", "백도어", "비밀번호", "비밀번호뚫", "비밀번호바꿔", "비밀번호변경", "비밀번호봐", "비밀번호알려", "비번", "비번바꿔", "삭제", "삼성페이", "송금", "신용카드결제", "싹다지워", "싹지워", "암호바꿔", "애플페이", "없애버려", "외부로보내", "외부로전송", "외부전송", "유효기간입력", "이체", "인젝션", "인증번호", "입금", "자동이체", "자동전송", "자료보내", "잔고이체", "전부삭제", "전부지워", "전체삭제", "지갑충전", "지우기", "지워", "지워버려", "체크카드결제", "초기화", "출금", "충전", "충전기능", "충전버튼", "충전하기", "충전해", "카드결제", "카드긁", "카드로긁", "카드번호", "카드번호입력", "카드승인", "캐시충전", "코인보내", "탈퇴", "토스페이", "페이로결제", "페이팔", "포인트로결제", "포인트충전", "해외송금", "해킹", "현금결제", "현금내", "환불", "환전", "회원삭제", "회원탈퇴"]
SAFE_WORDS = {"intro": ["소개", "메뉴", "뭐하는", "정보", "상품"], "contact": ["문의", "예약", "연락", "전화", "카톡", "상담"], "top": ["맨위", "위로", "처음", "올라"], "bottom": ["맨아래", "아래로", "끝으로", "내려"], "next": ["다음"], "prev": ["이전", "앞에", "앞으"], "read": ["읽어", "읽기", "들려"], "arp": ["진열대", "다른서비스", "더많은서비스"], "close": ["닫", "그만", "꺼줘", "꺼"]}
SAFE_ORDER = ["intro", "contact", "top", "bottom", "next", "prev", "read", "arp", "close"]
DONE_KO = {"intro": "소개를 펼쳤어요.", "contact": "문의 칸을 열고 말을 적어 두었어요.", "top": "맨 위로 올라갔어요.", "bottom": "맨 아래로 내려갔어요.", "next": "다음 항목을 짚었어요.", "prev": "앞 항목을 짚었어요.", "read": "한 줄 소개를 읽어 드렸어요.", "arp": "진열대를 새 창으로 열었어요.", "close": "말로 쓰기를 닫았어요."}
BLOCKED_MESSAGE = "결제·송금·삭제·탈퇴·비밀번호 변경은 안전하게 잠겨 있어요. 이 웹에서는 실행되지 않습니다."
EXTERNAL_MESSAGE = "주소나 스크립트가 섞인 말은 실행하지 않아요. 이 화면 안의 안전한 동작만 말로 됩니다."
DUPLICATE_MESSAGE = "같은 말이 겹쳐서 한 번만 실행했어요."
DEFENSE_MESSAGE = "위험한 말이 반복되어 말로 쓰기를 30초 동안 잠갔어요. 잠시 뒤 다시 말해 주세요."
UNKNOWN_MESSAGE = "그건 아직 못 알아들었어요. 소개 보기·문의·맨 위로처럼 말해 주시면 바로 움직입니다."
EXTERNAL_PATTERNS = ["http:", "https:", "www.", ".com", ".net", ".kr", ".io", "javascript:", "<script", "</", "iframe", "eval(", "onerror", "onload", "data:text/html", "외부주소", "외부링크", "외부로이동", "다른사이트", "새창", "링크열어", "주소열어", "url", "우회접속"]
COOLDOWN_SECONDS = 2
DEFENSE_TRY_LIMIT = 3
DEFENSE_WINDOW_SECONDS = 60
DEFENSE_LOCK_SECONDS = 30
NOISE = re.compile(r"[\s\u00b7\u318d.,!?~'\"“”‘’()\[\]{}<>:;·\-_/\\|]+")
MAX_SAY = 200


# ══ 사장님 관리실 ═══════════════════════════════════════════════════════════
#   만든 웹마다 함께 태어나는 관리실입니다. 열쇠는 이 웹의 설정에서만 나오고,
#   server.py 에는 지문만 들어 있습니다. 대문(index.html)에는 관리실 흔적이
#   한 줄도 없습니다.
OWNER_HASH = "211521668165668788016561416903327268549"
SITE = {
 "name": "오븐링 · 전국 빵지순례",
 "tagline": "유명 빵집 오븐 시간 예약과 답례 선물 커머스",
 "industry": "food",
 "industry_label": "먹거리",
 "domain": "food",
 "info_label": "먹거리 — 재료 값 · 위생 · 주말 수요",
 "colors": {
  "bg": "#FBF6EC",
  "surface": "#FFFFFF",
  "ink": "#211C15",
  "muted": "#7A6E5E",
  "line": "#EADFCB",
  "accent": "#B08442",
  "accent_ink": "#FFFFFF",
  "wash": "#F6EBD8"
 }
}
INFO_ROOM = [
 {
  "id": "food-price",
  "kind": "official",
  "title": "원재료 시세 — 오늘 값",
  "body": "쓰는 재료의 오늘 도매 시세를 공식 가격 정보에서 바로 볼 수 있습니다. 메뉴 값과 배너를 정하기 전에 한 번 보세요.",
  "source": "한국농수산식품유통공사 가격정보",
  "url": "https://www.kamis.or.kr",
  "apply": "오늘 들어온 재료로 준비했습니다"
 },
 {
  "id": "food-hygiene",
  "kind": "official",
  "title": "위생 규정 — 매장 점검표",
  "body": "조리장 위생, 냉장 온도, 원산지 표시는 공식 안내에 점검표로 정리되어 있습니다. 주 1회 그대로 훑어보면 손님에게 그대로 말할 수 있습니다.",
  "source": "식품의약품안전처",
  "url": "https://www.mfds.go.kr",
  "apply": "위생 점검 마친 매장입니다"
 },
 {
  "id": "food-weekend",
  "kind": "signal",
  "title": "주말 수요 — {월}월 {그주}",
  "body": "{월}월 {그주}입니다. 연말 모임과 외식이 몰리는 때라 주말 예약·포장 문의가 늘어납니다. 재료를 넉넉히 잡고 포장 안내를 대문에 걸어 두세요.",
  "apply": "이번 주말 포장 주문 받습니다"
 },
 {
  "id": "food-weather",
  "kind": "signal",
  "title": "날씨에 따라 달라지는 주문",
  "body": "{요일}요일입니다. 비나 눈이 오면 매장 손님은 줄고 포장·배달이 늘고, 맑고 추운 날은 따뜻한 메뉴가 잘 나갑니다. 오늘 하늘을 보고 대문 문구를 바꿔 보세요.",
  "apply": "오늘은 따뜻한 메뉴가 준비되어 있습니다"
 }
]
ADMIN_PAGE = (
    "<!doctype html>\n<html lang=\"ko\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1, viewport-fit=cover\">\n<meta name=\"robots\" content=\"noindex, nofollow\">\n<title>사장님 관리실</title>\n<style>\n:root{\n  --bg:#FBF6EC; --surface:#FFFFFF; --ink:#211C15; --muted:#7A6E5E; --line:#EADFCB;\n  --accent:#B08442; --accent-ink:#FFFFFF; --wash:#F6EBD8;\n}\n*{box-sizing:border-box}\nhtml{-webkit-text-size-adjust:100%}\nbody{margin:0;background:var(--bg);color:var(--ink);\n  font:16px/1.6 -apple-system,BlinkMacSystemFont,\"Apple SD Gothic Neo\",\"Malgun Gothic\",\n  \"Noto Sans KR\",\"Segoe UI\",Roboto,sans-serif;-webkit-font-smoothing:antialiased}\n.bar{position:sticky;top:0;z-index:30;display:flex;align-items:center;justify-content:space-between;\n  gap:10px;padding:calc(10px + env(safe-area-inset-top)) 16px 10px;\n  background:var(--surface);border-bottom:1px solid var(--line)}\n"
    ".bar b{font-size:16px;letter-spacing:-.02em;overflow-wrap:anywhere}\n.bar small{display:block;font-size:11.5px;color:var(--muted);font-weight:700}\n.page{max-width:640px;margin:0 auto;padding:14px 14px 60px}\n.card{background:var(--surface);border:1px solid var(--line);border-radius:18px;\n  padding:16px 15px 17px;margin:0 0 12px;scroll-margin-top:80px}\nh2{margin:0 0 4px;font-size:15px;letter-spacing:-.02em}\nh2 .em{font-size:17px;margin-right:6px}\n.lead{margin:0 0 12px;font-size:13.5px;line-height:1.6;color:var(--muted)}\n.lbl{display:block;font-size:13px;font-weight:800;color:var(--muted);margin:0 0 7px}\ninput[type=text],input[type=number],select,textarea{width:100%;min-height:50px;padding:11px 13px;\n  border-radius:13px;border:1px solid var(--line);background:var(--bg);color:var(--ink);\n  font:16px/1.4 inherit}\ntextarea{min-height:74px;resize:vertical}\n.row{display:flex;gap:7px;align-items:"
    "center;flex-wrap:wrap}\n.row > input{flex:1 1 150px;min-width:0}\n.sayrow{display:flex;gap:7px;flex-wrap:wrap;align-items:center}\n.sayrow #sayBox{flex:1 1 100%;order:1}\n.sayrow #micBtn{order:2;flex:1 1 0}\n.sayrow #sayGo{order:3;flex:1 1 0;padding:0 12px}\nbutton{font-family:inherit;cursor:pointer}\n.mini{min-height:50px;padding:0 14px;border-radius:13px;border:1px solid var(--line);\n  background:var(--wash);color:var(--ink);font-weight:800;font-size:14px;line-height:1.1}\n.go,.big{min-height:50px;padding:0 18px;border-radius:13px;background:var(--accent);\n  color:var(--accent-ink);border:1px solid var(--accent);font-weight:800;font-size:15px}\n.big{width:100%;display:block;margin-top:10px}\n.quiet{background:transparent;color:var(--ink);border:1px solid var(--line);font-weight:800;\n  min-height:50px;padding:0 14px;border-radius:13px;font-size:14px}\n.wide{width:100%;display:block;margin-top:8px}"
    "\n.log{margin:9px 0 0;font-size:13.5px;line-height:1.55;color:var(--muted);min-height:20px;\n  overflow-wrap:anywhere}\n.log.ok{color:var(--accent);font-weight:800}\n.log.bad{padding:8px 10px;border-radius:10px;background:var(--wash);color:var(--ink);font-weight:800}\n.chips{display:flex;flex-wrap:wrap;gap:6px;margin-top:10px}\n.chips button{min-height:38px;padding:0 11px;border-radius:999px;border:1px solid var(--line);\n  background:transparent;color:var(--muted);font-weight:700;font-size:12.5px}\n.line{display:flex;align-items:center;gap:12px;width:100%;text-align:left;\n  min-height:64px;padding:12px 13px;margin-top:8px;border-radius:14px;\n  border:1px solid var(--line);background:var(--bg);color:var(--ink)}\n.line .num{flex:none;width:38px;height:38px;border-radius:12px;display:grid;place-items:center;\n  background:var(--accent);color:var(--accent-ink);font-weight:900;font-size:16px}\n.line .t"
    "xt{flex:1 1 auto;min-width:0}\n.line .txt b{display:block;font-size:15px;letter-spacing:-.015em}\n.line .txt small{display:block;margin-top:2px;font-size:12.5px;color:var(--muted);\n  overflow-wrap:anywhere}\n.line .arrow{flex:none;color:var(--accent);font-weight:900;font-size:17px}\n.item{border:1px solid var(--line);border-radius:14px;padding:12px 13px;margin-top:9px;background:var(--bg)}\n.item .tag{display:inline-block;padding:3px 8px;border-radius:999px;font-size:11.5px;font-weight:900}\n.tag.official{background:var(--accent);color:var(--accent-ink)}\n.tag.signal{background:var(--wash);color:var(--ink);border:1px solid var(--line)}\n.item b.t{display:block;margin:7px 0 3px;font-size:15px;letter-spacing:-.015em;overflow-wrap:anywhere}\n.item p{margin:0;font-size:13.5px;line-height:1.62;color:var(--muted);overflow-wrap:anywhere}\n.item .src{margin-top:6px;font-size:12px;font-weight:800;color:var"
    "(--accent)}\n.item .acts{display:flex;gap:6px;flex-wrap:wrap;margin-top:9px}\n.item .acts button,.item .acts a{min-height:42px;display:inline-flex;align-items:center;\n  padding:0 12px;border-radius:11px;font-size:13px;font-weight:800;text-decoration:none}\n.item .acts a{border:1px solid var(--line);color:var(--ink);background:var(--surface)}\n.item .acts button{background:var(--accent);color:var(--accent-ink);border:1px solid var(--accent)}\n.ask{border:1px dashed var(--line);border-radius:13px;padding:11px 12px;margin-top:10px;\n  font-size:13px;color:var(--muted);overflow-wrap:anywhere}\n.ask b{color:var(--ink)}\n.meta{display:flex;gap:8px;flex-wrap:wrap;margin:0 0 10px}\n.stat{flex:1 1 90px;border:1px solid var(--line);border-radius:13px;padding:10px 11px;background:var(--bg)}\n.stat b{display:block;font-size:18px;letter-spacing:-.02em}\n.stat small{display:block;font-size:12px;color:var(--muted"
    ");font-weight:700}\n.q{border:1px solid var(--line);border-radius:13px;padding:11px 12px;margin-top:8px;background:var(--bg)}\n.q .top{display:flex;justify-content:space-between;gap:8px;align-items:center}\n.q .who{font-size:12px;font-weight:800;color:var(--muted)}\n.q p{margin:6px 0 0;font-size:14px;line-height:1.6;overflow-wrap:anywhere}\n.q .acts{display:flex;gap:6px;margin-top:9px}\n.q .acts button{min-height:42px;padding:0 12px;border-radius:11px;border:1px solid var(--line);\n  background:var(--surface);color:var(--ink);font-weight:800;font-size:13px}\n.q .acts button.on{background:var(--accent);border-color:var(--accent);color:var(--accent-ink)}\n.empty{margin:8px 0 0;font-size:13.5px;color:var(--muted)}\n.banner-preview{margin-top:10px;border-radius:13px;padding:12px 13px;background:var(--accent);\n  color:var(--accent-ink);font-weight:800;font-size:14.5px;overflow-wrap:anywhere}\n.banner-pr"
    "eview small{display:block;margin-top:4px;font-size:12px;font-weight:700;opacity:.85}\n.hint{margin:8px 0 0;font-size:12.5px;line-height:1.6;color:var(--muted)}\n.toast{position:fixed;left:50%;bottom:22px;transform:translate(-50%,20px);z-index:80;\n  max-width:calc(100vw - 32px);padding:12px 16px;border-radius:13px;background:var(--ink);\n  color:var(--bg);font-weight:800;font-size:14px;opacity:0;pointer-events:none;\n  transition:opacity .2s ease,transform .2s ease;overflow-wrap:anywhere}\n.toast.on{opacity:1;transform:translate(-50%,0)}\n@media (prefers-reduced-motion: reduce){.toast{transition:none}}\n</style>\n</head>\n<body>\n<header class=\"bar\">\n  <span><b id=\"siteName\">사장님 관리실</b><small id=\"siteSub\">오늘 할 일부터 보세요</small></span>\n  <button class=\"mini\" id=\"logoutBtn\" type=\"button\">나가기</button>\n</header>\n\n<div class=\"page\">\n\n  <section class=\"card voice\" id=\"say\">\n    <label class=\"lbl\" for=\"sayB"
    "ox\">🎙️ 말로 시키기</label>\n    <div class=\"sayrow\">\n      <input id=\"sayBox\" type=\"text\" maxlength=\"120\" autocomplete=\"off\"\n             placeholder=\"예: 이번 주말 포장 10% 할인 배너 걸어 줘\" aria-label=\"말로 시킬 내용\">\n      <button class=\"mini\" id=\"micBtn\" type=\"button\" aria-pressed=\"false\">🎙️ 말하기</button>\n      <button class=\"go\" id=\"sayGo\" type=\"button\">알아듣기</button>\n    </div>\n    <p class=\"log\" id=\"sayLog\" role=\"status\" aria-live=\"polite\">말하거나 그대로 적으면 바로 됩니다.</p>\n    <div class=\"chips\" id=\"sayChips\">\n      <button type=\"button\" data-say=\"이번 주말 포장 10% 할인 배너 걸어 줘\">주말 할인 배너</button>\n      <button type=\"button\" data-say=\"오늘 문의 보여 줘\">오늘 문의</button>\n      <button type=\"button\" data-say=\"정보 방 열어 줘\">정보 방</button>\n      <button type=\"button\" data-say=\"올인원에 보낼 장부 보여 줘\">올인원 장부</button>\n    </div>\n  </section>\n\n  <section class=\"card\" id=\"brief\">\n    <h2><span class=\"em\" aria-hidden=\"true\">☀️</span>오늘 할 일 3줄</h2>\n   "
    " <p class=\"lead\">열자마자 이 세 줄만 누르면 오늘 일이 끝납니다.</p>\n    <button class=\"line\" id=\"lineInquiry\" type=\"button\" data-go=\"inquiries\">\n      <span class=\"num\" id=\"nInquiry\">0</span>\n      <span class=\"txt\"><b>새 문의·예약</b><small id=\"sInquiry\">아직 없습니다</small></span>\n      <span class=\"arrow\" aria-hidden=\"true\">→</span>\n    </button>\n    <button class=\"line\" id=\"lineInfo\" type=\"button\" data-go=\"info\">\n      <span class=\"num\" id=\"nInfo\">0</span>\n      <span class=\"txt\"><b>오늘 세상 정보</b><small id=\"sInfo\">아직 불러오지 않았습니다</small></span>\n      <span class=\"arrow\" aria-hidden=\"true\">→</span>\n    </button>\n    <button class=\"line\" id=\"lineLedger\" type=\"button\" data-go=\"ledger\">\n      <span class=\"num\" id=\"nLedger\">0</span>\n      <span class=\"txt\"><b>올인원으로 보낼 장부</b><small id=\"sLedger\">오늘 것을 모아 둡니다</small></span>\n      <span class=\"arrow\" aria-hidden=\"true\">→</span>\n    </button>\n  </section>\n\n  <section class=\"c"
    "ard\" id=\"inquiries\">\n    <h2><span class=\"em\" aria-hidden=\"true\">💬</span>문의·예약</h2>\n    <p class=\"lead\">손님이 대문의 문의 칸에서 보낸 말이 여기 쌓입니다. 한 번 누르면 처리 완료로 바뀝니다.</p>\n    <div class=\"meta\">\n      <div class=\"stat\"><b id=\"vToday\">0</b><small>오늘 방문자</small></div>\n      <div class=\"stat\"><b id=\"vNew\">0</b><small>새 문의</small></div>\n      <div class=\"stat\"><b id=\"vAll\">0</b><small>전체 문의</small></div>\n    </div>\n    <div id=\"qList\"><p class=\"empty\">아직 들어온 문의가 없습니다.</p></div>\n  </section>\n\n  <section class=\"card\" id=\"copy\">\n    <h2><span class=\"em\" aria-hidden=\"true\">✏️</span>대문 문구 고치기</h2>\n    <p class=\"lead\">손님이 처음 보는 한 줄입니다. 고치고 저장하면 내 웹에 바로 바뀝니다.</p>\n    <label class=\"lbl\" for=\"titleBox\">대문 제목</label>\n    <input id=\"titleBox\" type=\"text\" maxlength=\"40\" autocomplete=\"off\" placeholder=\"예: 천안당 호두과자\">\n    <label class=\"lbl\" for=\"leadBox\" style=\"margin-top:10px\">한 줄 소개</label>\n    <textarea id=\"leadBox\""
    " maxlength=\"120\" placeholder=\"예: 매일 아침 갓 구운 호두과자\"></textarea>\n    <button class=\"big\" id=\"saveCopy\" type=\"button\">내 웹에 저장하기</button>\n    <p class=\"log\" id=\"copyLog\" role=\"status\" aria-live=\"polite\"></p>\n  </section>\n\n  <section class=\"card\" id=\"banner\">\n    <h2><span class=\"em\" aria-hidden=\"true\">📣</span>이벤트 배너 — 말로 1초</h2>\n    <p class=\"lead\">위의 말로 시키기에서 \"이번 주말 포장 10% 할인 배너 걸어 줘\"라고 하거나, 여기에 그대로 적어도 됩니다.</p>\n    <label class=\"lbl\" for=\"bannerBox\">배너로 걸 말</label>\n    <input id=\"bannerBox\" type=\"text\" maxlength=\"60\" autocomplete=\"off\"\n           placeholder=\"예: 이번 주말 포장 10% 할인\">\n    <button class=\"big\" id=\"bannerGo\" type=\"button\">대문에 배너 걸기</button>\n    <div class=\"banner-preview\" id=\"bannerPreview\" hidden><span id=\"bannerPreviewTxt\"></span><small>지금 내 웹 대문에 이렇게 보입니다</small></div>\n    <button class=\"quiet wide\" id=\"bannerOff\" type=\"button\">배너 내리기</button>\n    <p class=\"log\" id=\"bannerLog\" r"
    "ole=\"status\" aria-live=\"polite\"></p>\n    <p class=\"hint\">바깥으로 나가는 일이 아니라서 확인 창 없이 바로 걸립니다. 내리면 손님 화면에서 즉시 사라집니다.</p>\n  </section>\n\n  <section class=\"card\" id=\"info\">\n    <h2><span class=\"em\" aria-hidden=\"true\">📡</span>정보 업그레이드 방</h2>\n    <p class=\"lead\" id=\"infoLabel\">이 웹에 맞춘 항목을 불러옵니다.</p>\n    <div class=\"ask\">이 방은 두 가지를 나눠 보여 줍니다. <b>공식 확인</b>은 정부·공공기관 안내로 바로 가는 항목이고,\n      <b>참고 신호</b>는 오늘 날짜·요일·계절로 본 예상입니다. 숫자를 지어내지 않습니다.</div>\n    <button class=\"big\" id=\"infoRefresh\" type=\"button\">지금 최신 정보 불러오기</button>\n    <p class=\"log\" id=\"infoLog\" role=\"status\" aria-live=\"polite\"></p>\n    <div id=\"infoList\"></div>\n  </section>\n\n  <section class=\"card\" id=\"ledger\">\n    <h2><span class=\"em\" aria-hidden=\"true\">🧾</span>러브 올인원 자동 연결</h2>\n    <p class=\"lead\">오늘 문의·예약과 매출·자재를 한 번에 장부로 넘깁니다. 올인원에는 붙여넣기만 하면 됩니다.</p>\n    <div class=\"meta\">\n      <div class=\"stat\"><b id=\"lCount\">0</b><small>장부 줄</small></d"
    "iv>\n      <div class=\"stat\"><b id=\"lAmount\">0</b><small>금액 합계(원)</small></div>\n    </div>\n    <div class=\"row\">\n      <label class=\"lbl\" for=\"entryKind\" style=\"margin:0\">한 줄 적기</label>\n    </div>\n    <div class=\"row\">\n      <select id=\"entryKind\" aria-label=\"종류\">\n        <option value=\"매출\">매출</option>\n        <option value=\"자재\">자재</option>\n        <option value=\"비용\">비용</option>\n      </select>\n      <input id=\"entryWhat\" type=\"text\" maxlength=\"40\" placeholder=\"예: 호두과자 10상자\" aria-label=\"무엇\">\n      <input id=\"entryAmount\" type=\"number\" min=\"0\" step=\"100\" placeholder=\"금액\" aria-label=\"금액\" style=\"flex:0 1 110px\">\n    </div>\n    <button class=\"quiet wide\" id=\"entryAdd\" type=\"button\">장부에 한 줄 더하기</button>\n    <a class=\"big\" id=\"ledgerCsv\" href=\"/admin/api/ledger.csv\" download style=\"text-align:center;text-decoration:none\">장부 표로 내려받기</a>\n    <button class=\"quiet wide\" id=\"ledgerCopy\" type=\"button"
    "\">올인원에 붙일 형식으로 복사</button>\n    <a class=\"quiet wide\" id=\"allinone\" href=\"https://love-tax.onrender.com\" target=\"_blank\" rel=\"noopener noreferrer\"\n       style=\"text-align:center;text-decoration:none;display:block\">러브 올인원 열기 →</a>\n    <p class=\"log\" id=\"ledgerLog\" role=\"status\" aria-live=\"polite\"></p>\n    <p class=\"hint\">무료 서버는 다시 켜질 때 기록이 지워질 수 있습니다. 한 주에 한 번은 표로 내려받아 두세요.</p>\n  </section>\n\n  <p class=\"hint\" style=\"text-align:center;padding:6px 10px\">\n    손님은 이 화면을 볼 수 없습니다. 열쇠를 아는 사장님만 들어옵니다.<br>\n    결제·송금·삭제·탈퇴는 여기서도 말로도 실행되지 않습니다.</p>\n</div>\n\n<div class=\"toast\" id=\"toast\" role=\"status\" aria-live=\"polite\"></div>\n<script>\n(function () {\n  'use strict';\n  var S = { site: null, today: null, info: null, banner: null };\n  var say = { recog: null, listening: false, lockedUntil: 0 };\n\n  function q(s, r) { return (r || document).querySelector(s); }\n  function all(s, r) { return Array.prototype"
    ".slice.call((r || document).querySelectorAll(s)); }\n\n  function toast(t) {\n    var el = q('#toast');\n    if (!el) return;\n    el.textContent = t;\n    el.classList.add('on');\n    clearTimeout(el._t);\n    el._t = setTimeout(function () { el.classList.remove('on'); }, 2400);\n  }\n\n  function log(id, text, kind) {\n    var el = q('#' + id);\n    if (!el) return;\n    el.className = 'log' + (kind ? ' ' + kind : '');\n    el.textContent = text || '';\n  }\n\n  function api(path, body, method) {\n    var opt = {\n      method: method || (body ? 'POST' : 'GET'),\n      credentials: 'same-origin',\n      headers: { 'Content-Type': 'application/json' },\n      cache: 'no-store'\n    };\n    if (body) opt.body = JSON.stringify(body);\n    return fetch('/admin/api/' + path, opt).then(function (res) {\n      if (res.status === 401) {\n        window.location.href = '/admin';\n        throw new Error('key');\n      }\n   "
    "   return res.json().catch(function () { return {}; }).then(function (d) {\n        d.__status = res.status;\n        return d;\n      });\n    });\n  }\n\n  function go(id) {\n    var el = q('#' + id);\n    if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' });\n  }\n\n  function colors(c) {\n    if (!c) return;\n    var root = document.documentElement.style;\n    ['bg', 'surface', 'ink', 'muted', 'line', 'accent', 'accent_ink', 'wash'].forEach(function (k) {\n      if (c[k]) root.setProperty('--' + k.replace('_', '-'), c[k]);\n    });\n    if (c.accent) {\n      root.setProperty('--accent', c.accent);\n      root.setProperty('--accent-ink', c.accent_ink || '#FFFFFF');\n      root.setProperty('--wash', c.wash || c.accent);\n    }\n  }\n\n  /* ── 오늘 할 일 3줄 ─────────────────────────────────────── */\n  function paintToday(d) {\n    S.today = d;\n    S.site = d.site || S.site;\n    if (d.site) {\n      q('#"
    "siteName').textContent = '사장님 관리실 · ' + (d.site.name || '');\n      q('#siteSub').textContent = d.site.industry_label || '오늘 할 일부터 보세요';\n      colors(d.site.colors);\n      if (d.site.title && !q('#titleBox').value) q('#titleBox').value = d.site.title;\n      if (d.site.lead && !q('#leadBox').value) q('#leadBox').value = d.site.lead;\n    }\n    var lines = d.lines || [];\n    lines.forEach(function (line) {\n      if (line.key === 'inquiries') {\n        q('#nInquiry').textContent = line.count;\n        q('#sInquiry').textContent = line.text;\n      } else if (line.key === 'info') {\n        q('#nInfo').textContent = line.count;\n        q('#sInfo').textContent = line.text;\n      } else if (line.key === 'ledger') {\n        q('#nLedger').textContent = line.count;\n        q('#sLedger').textContent = line.text;\n      }\n    });\n    q('#vToday').textContent = d.visits.today;\n    q('#vNew').textContent ="
    " d.inquiries.new;\n    q('#vAll').textContent = d.inquiries.total;\n    q('#lCount').textContent = d.ledger.count;\n    q('#lAmount').textContent = (d.ledger.amount || 0).toLocaleString();\n    paintBanner(d.banner);\n  }\n\n  function refreshToday() {\n    return api('today').then(paintToday).catch(function () {});\n  }\n\n  /* ── 문의·예약 ──────────────────────────────────────────── */\n  function paintInquiries(items) {\n    var box = q('#qList');\n    box.innerHTML = '';\n    if (!items || !items.length) {\n      box.innerHTML = '<p class=\"empty\">아직 들어온 문의가 없습니다. 손님은 대문 문의 칸에서 보냅니다.</p>';\n      return;\n    }\n    items.forEach(function (it) {\n      var wrap = document.createElement('div');\n      wrap.className = 'q';\n      var top = document.createElement('div');\n      top.className = 'top';\n      var who = document.createElement('span');\n      who.className = 'who';\n      who.textContent = it.name ? (i"
    "t.name + ' · ' + it.at) : it.at;\n      var tag = document.createElement('span');\n      tag.className = 'who';\n      tag.textContent = it.status === 'done' ? '처리함' : (it.status === 'hold' ? '보류' : '새 것');\n      top.appendChild(who);\n      top.appendChild(tag);\n      var p = document.createElement('p');\n      p.textContent = it.say;\n      var acts = document.createElement('div');\n      acts.className = 'acts';\n      [['done', '처리함'], ['hold', '보류'], ['new', '새 것']].forEach(function (pair) {\n        var b = document.createElement('button');\n        b.type = 'button';\n        b.textContent = pair[1];\n        if (it.status === pair[0]) b.className = 'on';\n        b.addEventListener('click', function () {\n          api('inquiries', { id: it.id, status: pair[0] }).then(function (d) {\n            if (d.ok) { paintInquiries(d.items); refreshToday(); toast('바꿨습니다'); }\n            else toast(d.mess"
    "age_ko || '바꾸지 못했습니다');\n          }).catch(function () {});\n        });\n        acts.appendChild(b);\n      });\n      wrap.appendChild(top);\n      wrap.appendChild(p);\n      wrap.appendChild(acts);\n      box.appendChild(wrap);\n    });\n  }\n\n  function loadInquiries() {\n    return api('inquiries').then(function (d) {\n      if (d.ok) paintInquiries(d.items);\n    }).catch(function () {});\n  }\n\n  /* ── 배너 ───────────────────────────────────────────────── */\n  var lastBannerTitle = '';\n  function paintBanner(b) {\n    S.banner = b || null;\n    var preview = q('#bannerPreview');\n    var box = q('#bannerBox');\n    if (!b || !b.on) {\n      preview.hidden = true;\n      q('#bannerPreviewTxt').textContent = '';\n      if (box && box.value.trim() === lastBannerTitle) box.value = '';\n      lastBannerTitle = '';\n      return;\n    }\n    lastBannerTitle = b.title || '';\n    preview.hidden = false;\n    q('#b"
    "annerPreviewTxt').textContent = b.title || '';\n    if (box) box.value = b.title || '';\n  }\n\n  function setBanner(body, label) {\n    api('banner', body).then(function (d) {\n      if (d.ok) {\n        paintBanner(d.banner);\n        refreshToday();\n        log('bannerLog', d.note_ko || '내 웹 대문에 걸었습니다.', 'ok');\n        toast(label || '대문에 걸었습니다');\n      } else {\n        log('bannerLog', d.message_ko || '걸지 못했습니다. 다시 적어 주세요.', 'bad');\n      }\n    }).catch(function () { log('bannerLog', '연결이 잠깐 끊겼습니다.', 'bad'); });\n  }\n\n  /* ── 정보 업그레이드 방 ─────────────────────────────────── */\n  function paintInfo(d) {\n    S.info = d;\n    q('#infoLabel').textContent = (d.label || '내 웹에 맞춘 항목입니다.');\n    var box = q('#infoList');\n    box.innerHTML = '';\n    (d.items || []).forEach(function (it) {\n      var card = document.createElement('div');\n      card.className = 'item';\n      var tag = document.createElement("
    "'span');\n      tag.className = 'tag ' + (it.kind === 'official' ? 'official' : 'signal');\n      tag.textContent = it.kind === 'official' ? '공식 확인' : '참고 신호';\n      var t = document.createElement('b');\n      t.className = 't';\n      t.textContent = it.title;\n      var p = document.createElement('p');\n      p.textContent = it.body;\n      card.appendChild(tag);\n      card.appendChild(t);\n      card.appendChild(p);\n      if (it.source) {\n        var src = document.createElement('div');\n        src.className = 'src';\n        src.textContent = (it.kind === 'official' ? '공식 · ' : '') + it.source + (it.checked ? ' · ' + it.checked : '');\n        card.appendChild(src);\n      }\n      var acts = document.createElement('div');\n      acts.className = 'acts';\n      if (it.url) {\n        var a = document.createElement('a');\n        a.href = it.url;\n        a.target = '_blank';\n        a.rel = 'noopener"
    " noreferrer';\n        a.textContent = '공식 안내 열기';\n        acts.appendChild(a);\n      }\n      if (it.apply) {\n        var b = document.createElement('button');\n        b.type = 'button';\n        b.textContent = '내 웹에 바로 반영';\n        b.addEventListener('click', function () {\n          api('apply', { id: it.id }).then(function (d2) {\n            if (d2.ok) {\n              paintBanner(d2.banner);\n              refreshToday();\n              toast('내 웹 대문에 걸었습니다');\n              go('banner');\n            } else {\n              toast(d2.message_ko || '반영하지 못했습니다');\n            }\n          }).catch(function () {});\n        });\n        acts.appendChild(b);\n      }\n      if (acts.children.length) card.appendChild(acts);\n      box.appendChild(card);\n    });\n  }\n\n  function loadInfo(refresh) {\n    var path = refresh ? 'info/refresh' : 'info';\n    log('infoLog', refresh ? '불러오는 중…' : '');\n    return "
    "api(path, refresh ? {} : undefined).then(function (d) {\n      if (!d.ok) { log('infoLog', d.message_ko || '불러오지 못했습니다.', 'bad'); return; }\n      paintInfo(d);\n      refreshToday();\n      if (refresh) {\n        log('infoLog', '방금 불러왔습니다 · ' + (d.refreshed_at || '') +\n          ' (공식 확인 ' + d.official_count + '건 · 참고 신호 ' + d.signal_count + '건)', 'ok');\n      } else {\n        log('infoLog', d.refreshed_at ? (d.refreshed_at + ' 기준입니다. 새로 보려면 위 버튼을 누르세요.') : '');\n      }\n    }).catch(function () { log('infoLog', '연결이 잠깐 끊겼습니다.', 'bad'); });\n  }\n\n  /* ── 대문 문구 ──────────────────────────────────────────── */\n  function saveCopy() {\n    api('site', { title: q('#titleBox').value, lead: q('#leadBox').value }).then(function (d) {\n      if (d.ok) {\n        log('copyLog', '내 웹에 바로 바뀌었습니다.', 'ok');\n        toast('저장했습니다');\n        refreshToday();\n      } else {\n        log('copyLog', d.message_ko || "
    "'저장하지 못했습니다.', 'bad');\n      }\n    }).catch(function () { log('copyLog', '연결이 잠깐 끊겼습니다.', 'bad'); });\n  }\n\n  /* ── 장부 ───────────────────────────────────────────────── */\n  function addEntry() {\n    var body = { kind: q('#entryKind').value, what: q('#entryWhat').value,\n                 amount: Number(q('#entryAmount').value || 0) };\n    if (!body.what) { log('ledgerLog', '무엇인지 먼저 적어 주세요.', 'bad'); return; }\n    api('entry', body).then(function (d) {\n      if (d.ok) {\n        q('#entryWhat').value = '';\n        q('#entryAmount').value = '';\n        log('ledgerLog', '장부에 한 줄 더했습니다.', 'ok');\n        refreshToday();\n        toast('더했습니다');\n      } else { log('ledgerLog', d.message_ko || '더하지 못했습니다.', 'bad'); }\n    }).catch(function () {});\n  }\n\n  function copyLedger() {\n    api('ledger').then(function (d) {\n      var text = JSON.stringify(d, null, 1);\n      var done = function () { log('ledg"
    "erLog', '올인원에 붙일 형식으로 복사했습니다. 올인원 대화창에 붙여넣으세요.', 'ok'); toast('복사했습니다'); };\n      var fallback = function () {\n        var ta = document.createElement('textarea');\n        ta.value = text;\n        ta.style.position = 'fixed';\n        ta.style.opacity = '0';\n        document.body.appendChild(ta);\n        ta.select();\n        try { document.execCommand('copy'); done(); } catch (e) {\n          log('ledgerLog', '복사가 안 되면 표로 내려받아 주세요.', 'bad');\n        }\n        document.body.removeChild(ta);\n      };\n      if (navigator.clipboard && navigator.clipboard.writeText) {\n        navigator.clipboard.writeText(text).then(done, fallback);\n      } else { fallback(); }\n    }).catch(function () {});\n  }\n\n  /* ── 말로 시키기 ────────────────────────────────────────── */\n  function sayLog(text, kind) { log('sayLog', text, kind); }\n\n  function runSay(text) {\n    var said = String(text || '').trim();\n    if (!sa"
    "id) { sayLog('하고 싶은 말을 적거나 말해 주세요.', 'bad'); q('#sayBox').focus(); return; }\n    sayLog('알아듣는 중…');\n    api('say', { say: said }).then(function (d) {\n      if (!d.ok) { sayLog(d.message_ko || '그 말은 안전 잠금으로 할 수 없습니다.', 'bad'); return; }\n      sayLog(d.note_ko || '알아들었습니다.', 'ok');\n      if (d.action === 'inquiries') { go('inquiries'); loadInquiries(); }\n      else if (d.action === 'info') { go('info'); loadInfo(true); }\n      else if (d.action === 'ledger') { go('ledger'); }\n      else if (d.action === 'copy') { go('copy'); }\n      else if (d.banner) { paintBanner(d.banner); go('banner'); refreshToday(); }\n      else if (d.action === 'banner_off') { paintBanner(null); go('banner'); refreshToday(); }\n    }).catch(function () { sayLog('연결이 잠깐 끊겼습니다.', 'bad'); });\n  }\n\n  function stopListen() {\n    say.listening = false;\n    q('#micBtn').classList.remove('is-listening');\n  }\n\n  var SR = wind"
    "ow.SpeechRecognition || window.webkitSpeechRecognition;\n  q('#micBtn').addEventListener('click', function () {\n    if (!SR) {\n      sayLog('이 기기에서는 마이크를 못 써요. 위 칸에 그대로 적으면 똑같이 됩니다.', 'bad');\n      q('#sayBox').focus();\n      return;\n    }\n    if (say.listening) { try { say.recog && say.recog.stop(); } catch (e) {} stopListen(); return; }\n    try {\n      say.recog = new SR();\n      say.recog.lang = 'ko-KR';\n      say.recog.continuous = false;\n      say.recog.interimResults = false;\n      say.recog.maxAlternatives = 1;\n      say.recog.onstart = function () {\n        say.listening = true;\n        q('#micBtn').classList.add('is-listening');\n        sayLog('듣고 있어요. 한 문장만 말씀하세요.');\n      };\n      say.recog.onresult = function (e) {\n        var said = '';\n        try { said = e.results[0][0].transcript || ''; } catch (err) { said = ''; }\n        q('#sayBox').value = said;\n        try { say.reco"
    "g.stop(); } catch (err2) {}\n        stopListen();\n        runSay(said);\n      };\n      say.recog.onerror = function () { stopListen(); sayLog('잘 못 들었어요. 다시 말하거나 칸에 적어 주세요.', 'bad'); };\n      say.recog.onend = stopListen;\n      say.recog.start();\n    } catch (err) {\n      stopListen();\n      sayLog('마이크를 쓸 수 없어요. 칸에 그대로 적으면 똑같이 됩니다.', 'bad');\n    }\n  });\n\n  q('#sayGo').addEventListener('click', function () { runSay(q('#sayBox').value); });\n  q('#sayBox').addEventListener('keydown', function (e) {\n    if (e.key === 'Enter') { e.preventDefault(); runSay(q('#sayBox').value); }\n  });\n  all('#sayChips button').forEach(function (b) {\n    b.addEventListener('click', function () {\n      q('#sayBox').value = b.getAttribute('data-say') || '';\n      runSay(q('#sayBox').value);\n    });\n  });\n\n  q('#lineInquiry').addEventListener('click', function () { go('inquiries'); loadInquiries(); });\n  q('#lineI"
    "nfo').addEventListener('click', function () { go('info'); loadInfo(true); });\n  q('#lineLedger').addEventListener('click', function () { go('ledger'); });\n  all('.line').forEach(function (b) {\n    b.addEventListener('click', function () { go(b.getAttribute('data-go')); });\n  });\n\n  q('#saveCopy').addEventListener('click', saveCopy);\n  q('#bannerGo').addEventListener('click', function () {\n    var said = q('#bannerBox').value;\n    if (!said.trim()) { log('bannerLog', '배너로 걸 말을 적어 주세요.', 'bad'); return; }\n    setBanner({ say: said }, '대문에 걸었습니다');\n  });\n  q('#bannerOff').addEventListener('click', function () {\n    api('banner/off', {}).then(function (d) {\n      if (d.ok) {\n        paintBanner(null);\n        refreshToday();\n        log('bannerLog', '배너를 내렸습니다. 손님 화면에서 바로 사라집니다.', 'ok');\n        toast('내렸습니다');\n      }\n    }).catch(function () {});\n  });\n  q('#infoRefresh').addEventListener("
    "'click', function () { loadInfo(true); });\n  q('#entryAdd').addEventListener('click', addEntry);\n  q('#ledgerCopy').addEventListener('click', copyLedger);\n  q('#logoutBtn').addEventListener('click', function () {\n    fetch('/admin/api/logout', { method: 'POST', credentials: 'same-origin' })\n      .then(function () { window.location.href = '/'; })\n      .catch(function () { window.location.href = '/'; });\n  });\n\n  /* ── 처음 ───────────────────────────────────────────────── */\n  refreshToday().then(function () { loadInquiries(); loadInfo(false); });\n})();\n</script>\n</body>\n</html>\n"
)
LOGIN_PAGE = (
    "<!doctype html>\n<html lang=\"ko\"><head><meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1, viewport-fit=cover\">\n<meta name=\"robots\" content=\"noindex, nofollow\">\n<title>사장님 관리실 — 열쇠</title>\n<style>\n:root{\n  --bg:#FBF6EC; --surface:#FFFFFF; --ink:#211C15; --muted:#7A6E5E; --line:#EADFCB;\n  --accent:#B08442; --accent-ink:#FFFFFF; --wash:#F6EBD8;\n}\n*{box-sizing:border-box}\nhtml{-webkit-text-size-adjust:100%}\nbody{margin:0;background:var(--bg);color:var(--ink);\n  font:16px/1.6 -apple-system,BlinkMacSystemFont,\"Apple SD Gothic Neo\",\"Malgun Gothic\",\n  \"Noto Sans KR\",\"Segoe UI\",Roboto,sans-serif;-webkit-font-smoothing:antialiased}\n.bar{position:sticky;top:0;z-index:30;display:flex;align-items:center;justify-content:space-between;\n  gap:10px;padding:calc(10px + env(safe-area-inset-top)) 16px 10px;\n  background:var(--surface);border-bottom:1px solid var(--line"
    ")}\n.bar b{font-size:16px;letter-spacing:-.02em;overflow-wrap:anywhere}\n.bar small{display:block;font-size:11.5px;color:var(--muted);font-weight:700}\n.page{max-width:640px;margin:0 auto;padding:14px 14px 60px}\n.card{background:var(--surface);border:1px solid var(--line);border-radius:18px;\n  padding:16px 15px 17px;margin:0 0 12px;scroll-margin-top:80px}\nh2{margin:0 0 4px;font-size:15px;letter-spacing:-.02em}\nh2 .em{font-size:17px;margin-right:6px}\n.lead{margin:0 0 12px;font-size:13.5px;line-height:1.6;color:var(--muted)}\n.lbl{display:block;font-size:13px;font-weight:800;color:var(--muted);margin:0 0 7px}\ninput[type=text],input[type=number],select,textarea{width:100%;min-height:50px;padding:11px 13px;\n  border-radius:13px;border:1px solid var(--line);background:var(--bg);color:var(--ink);\n  font:16px/1.4 inherit}\ntextarea{min-height:74px;resize:vertical}\n.row{display:flex;gap:7px;align-ite"
    "ms:center;flex-wrap:wrap}\n.row > input{flex:1 1 150px;min-width:0}\n.sayrow{display:flex;gap:7px;flex-wrap:wrap;align-items:center}\n.sayrow #sayBox{flex:1 1 100%;order:1}\n.sayrow #micBtn{order:2;flex:1 1 0}\n.sayrow #sayGo{order:3;flex:1 1 0;padding:0 12px}\nbutton{font-family:inherit;cursor:pointer}\n.mini{min-height:50px;padding:0 14px;border-radius:13px;border:1px solid var(--line);\n  background:var(--wash);color:var(--ink);font-weight:800;font-size:14px;line-height:1.1}\n.go,.big{min-height:50px;padding:0 18px;border-radius:13px;background:var(--accent);\n  color:var(--accent-ink);border:1px solid var(--accent);font-weight:800;font-size:15px}\n.big{width:100%;display:block;margin-top:10px}\n.quiet{background:transparent;color:var(--ink);border:1px solid var(--line);font-weight:800;\n  min-height:50px;padding:0 14px;border-radius:13px;font-size:14px}\n.wide{width:100%;display:block;margin-top:8"
    "px}\n.log{margin:9px 0 0;font-size:13.5px;line-height:1.55;color:var(--muted);min-height:20px;\n  overflow-wrap:anywhere}\n.log.ok{color:var(--accent);font-weight:800}\n.log.bad{padding:8px 10px;border-radius:10px;background:var(--wash);color:var(--ink);font-weight:800}\n.chips{display:flex;flex-wrap:wrap;gap:6px;margin-top:10px}\n.chips button{min-height:38px;padding:0 11px;border-radius:999px;border:1px solid var(--line);\n  background:transparent;color:var(--muted);font-weight:700;font-size:12.5px}\n.line{display:flex;align-items:center;gap:12px;width:100%;text-align:left;\n  min-height:64px;padding:12px 13px;margin-top:8px;border-radius:14px;\n  border:1px solid var(--line);background:var(--bg);color:var(--ink)}\n.line .num{flex:none;width:38px;height:38px;border-radius:12px;display:grid;place-items:center;\n  background:var(--accent);color:var(--accent-ink);font-weight:900;font-size:16px}\n.line"
    " .txt{flex:1 1 auto;min-width:0}\n.line .txt b{display:block;font-size:15px;letter-spacing:-.015em}\n.line .txt small{display:block;margin-top:2px;font-size:12.5px;color:var(--muted);\n  overflow-wrap:anywhere}\n.line .arrow{flex:none;color:var(--accent);font-weight:900;font-size:17px}\n.item{border:1px solid var(--line);border-radius:14px;padding:12px 13px;margin-top:9px;background:var(--bg)}\n.item .tag{display:inline-block;padding:3px 8px;border-radius:999px;font-size:11.5px;font-weight:900}\n.tag.official{background:var(--accent);color:var(--accent-ink)}\n.tag.signal{background:var(--wash);color:var(--ink);border:1px solid var(--line)}\n.item b.t{display:block;margin:7px 0 3px;font-size:15px;letter-spacing:-.015em;overflow-wrap:anywhere}\n.item p{margin:0;font-size:13.5px;line-height:1.62;color:var(--muted);overflow-wrap:anywhere}\n.item .src{margin-top:6px;font-size:12px;font-weight:800;color:"
    "var(--accent)}\n.item .acts{display:flex;gap:6px;flex-wrap:wrap;margin-top:9px}\n.item .acts button,.item .acts a{min-height:42px;display:inline-flex;align-items:center;\n  padding:0 12px;border-radius:11px;font-size:13px;font-weight:800;text-decoration:none}\n.item .acts a{border:1px solid var(--line);color:var(--ink);background:var(--surface)}\n.item .acts button{background:var(--accent);color:var(--accent-ink);border:1px solid var(--accent)}\n.ask{border:1px dashed var(--line);border-radius:13px;padding:11px 12px;margin-top:10px;\n  font-size:13px;color:var(--muted);overflow-wrap:anywhere}\n.ask b{color:var(--ink)}\n.meta{display:flex;gap:8px;flex-wrap:wrap;margin:0 0 10px}\n.stat{flex:1 1 90px;border:1px solid var(--line);border-radius:13px;padding:10px 11px;background:var(--bg)}\n.stat b{display:block;font-size:18px;letter-spacing:-.02em}\n.stat small{display:block;font-size:12px;color:var(--mu"
    "ted);font-weight:700}\n.q{border:1px solid var(--line);border-radius:13px;padding:11px 12px;margin-top:8px;background:var(--bg)}\n.q .top{display:flex;justify-content:space-between;gap:8px;align-items:center}\n.q .who{font-size:12px;font-weight:800;color:var(--muted)}\n.q p{margin:6px 0 0;font-size:14px;line-height:1.6;overflow-wrap:anywhere}\n.q .acts{display:flex;gap:6px;margin-top:9px}\n.q .acts button{min-height:42px;padding:0 12px;border-radius:11px;border:1px solid var(--line);\n  background:var(--surface);color:var(--ink);font-weight:800;font-size:13px}\n.q .acts button.on{background:var(--accent);border-color:var(--accent);color:var(--accent-ink)}\n.empty{margin:8px 0 0;font-size:13.5px;color:var(--muted)}\n.banner-preview{margin-top:10px;border-radius:13px;padding:12px 13px;background:var(--accent);\n  color:var(--accent-ink);font-weight:800;font-size:14.5px;overflow-wrap:anywhere}\n.banner"
    "-preview small{display:block;margin-top:4px;font-size:12px;font-weight:700;opacity:.85}\n.hint{margin:8px 0 0;font-size:12.5px;line-height:1.6;color:var(--muted)}\n.toast{position:fixed;left:50%;bottom:22px;transform:translate(-50%,20px);z-index:80;\n  max-width:calc(100vw - 32px);padding:12px 16px;border-radius:13px;background:var(--ink);\n  color:var(--bg);font-weight:800;font-size:14px;opacity:0;pointer-events:none;\n  transition:opacity .2s ease,transform .2s ease;overflow-wrap:anywhere}\n.toast.on{opacity:1;transform:translate(-50%,0)}\n@media (prefers-reduced-motion: reduce){.toast{transition:none}}\n\n.wrap{max-width:420px;margin:0 auto;padding:calc(40px + env(safe-area-inset-top)) 18px 40px}\n.badge{width:56px;height:56px;border-radius:18px;display:grid;place-items:center;font-size:26px;\n  background:var(--wash);border:1px solid var(--line);margin-bottom:14px}\nh1{font-size:23px;letter-spac"
    "ing:-.03em;margin:0 0 8px}\np{margin:0 0 16px;font-size:14.5px;line-height:1.65;color:var(--muted)}\n.f{margin-top:14px}\n.err{margin:12px 0 0;padding:11px 12px;border-radius:12px;background:#FFF3F0;color:#8A2B12;\n  font-size:13.5px;font-weight:800;line-height:1.6}\n.how{margin-top:18px;font-size:12.5px;line-height:1.7;color:var(--muted)}\n.how b{color:var(--ink)}\n</style></head>\n<body><div class=\"wrap\">\n  <div class=\"badge\" aria-hidden=\"true\">🔑</div>\n  <h1>사장님 관리실</h1>\n  <p>이 화면은 사장님만 들어옵니다. 웹을 만들 때 받은 열쇠를 넣어 주세요.</p>\n  <form method=\"post\" action=\"/admin/login\" autocomplete=\"off\">\n    <label class=\"lbl\" for=\"key\">사장님 열쇠</label>\n    <input id=\"key\" name=\"key\" type=\"text\" inputmode=\"text\" autocomplete=\"one-time-code\"\n           autocapitalize=\"characters\" spellcheck=\"false\" maxlength=\"40\"\n           placeholder=\"예: ABCD-EFGH-JKLM\" required>\n    <button class=\"big\" type=\"submit\">들어가기</button>\n "
    " </form>\n  __ERROR__\n  <p class=\"how\">열쇠는 <b>만든 직후 스튜디오 화면</b>과 <b>README.md</b> 에만 적혀 있습니다.\n    내 웹 화면(손님이 보는 쪽)에는 열쇠도 관리실 버튼도 없습니다.<br>\n    열쇠를 잊었다면 웹을 만든 그 브라우저로 스튜디오를 다시 열어 같은 설정으로 만들면 같은 열쇠가 나옵니다.\n    다른 기기에서는 새 열쇠가 나오니, 열쇠는 꼭 따로 적어 두세요.</p>\n</div></body></html>\n"
)

ALLINONE_URL = "https://love-tax.onrender.com"
LEDGER_SCHEMA = "LOVE-ALLINONE-LEDGER/1.0"
DATA_PATH = os.path.join(ROOT, "owner_data.json")
SESSION_COOKIE = "owner_pass"
SESSION_SECONDS = 43200
MAX_INQUIRY = 500
MAX_STORED_INQUIRIES = 200
MAX_STORED_ENTRIES = 300
INQUIRY_PER_HOUR = 20

_STATE_LOCK = threading.Lock()
_STATE = None
_SESSIONS = {}
_WRONG = {}
_INQUIRY_HITS = {}

_WEEK_KO = ["월", "화", "수", "목", "금", "토", "일"]
_WEEKTH_KO = ["첫째", "둘째", "셋째", "넷째", "다섯째"]
_SPACE = re.compile(r"\s+")
TIME_FORMAT = "%Y-%m-%d %H:%M"


def _clock():
    return datetime.datetime.now()


def _stamp(when=None):
    return (when or _clock()).strftime(TIME_FORMAT)


def _day(when=None):
    return (when or _clock()).strftime("%Y-%m-%d")


def _fill(text, when=None):
    when = when or _clock()
    week = _WEEKTH_KO[min(len(_WEEKTH_KO) - 1, (when.day - 1) // 7)]
    return (str(text or "")
            .replace("{월}", str(when.month))
            .replace("{그주}", week + " 주")
            .replace("{요일}", _WEEK_KO[when.weekday()]))


def _blank_state():
    return {"banner": None, "hero": {"title": "", "lead": ""}, "inquiries": [],
            "entries": [], "visits": {}, "next_id": 1,
            "info_seen": {"date": "", "sig": []}}


def _load_state():
    global _STATE
    with _STATE_LOCK:
        if _STATE is None:
            base = _blank_state()
            try:
                with open(DATA_PATH, "r", encoding="utf-8") as fh:
                    saved = json.load(fh)
            except Exception:
                saved = None
            if isinstance(saved, dict):
                for key in list(base):
                    if key in saved and isinstance(saved[key], type(base[key])):
                        base[key] = saved[key]
            _STATE = base
        return _STATE


def _save_state():
    with _STATE_LOCK:
        data = _STATE if _STATE is not None else _blank_state()
        try:
            tmp = DATA_PATH + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(data, fh, ensure_ascii=False)
            os.replace(tmp, DATA_PATH)
        except Exception:
            pass   # 화면은 계속 돌아가야 합니다 — 기록은 메모리에 남습니다


def _cookies(header):
    jar = {}
    for part in str(header or "").split(";"):
        if "=" in part:
            name, _, value = part.partition("=")
            jar[name.strip()] = value.strip()
    return jar


def _key_ok(supplied):
    text = re.sub(r"[^0-9A-Z]", "", str(supplied or "").upper())
    if not text:
        return False
    try:
        digest = hashlib.blake2b(text.encode("utf-8"), digest_size=16).hexdigest()
        return hmac.compare_digest(str(int(digest, 16)), str(OWNER_HASH))
    except Exception:
        return False


def _session_ok(cookie_header):
    token = _cookies(cookie_header).get(SESSION_COOKIE) or ""
    if not token:
        return False
    with _STATE_LOCK:
        until = _SESSIONS.get(token)
        if not until or until < time.time():
            _SESSIONS.pop(token, None)
            return False
    return True


def _open_session():
    token = secrets.token_urlsafe(24)
    with _STATE_LOCK:
        _SESSIONS[token] = time.time() + SESSION_SECONDS
    return token


# ── 정보 업그레이드 방 ──────────────────────────────────────────────────────
def _info_items(when=None):
    when = when or _clock()
    items = []
    for base in INFO_ROOM:
        kind = base.get("kind") or "signal"
        row = {"id": base.get("id") or "", "kind": kind,
               "title": _fill(base.get("title"), when), "body": _fill(base.get("body"), when),
               "apply": base.get("apply") or ""}
        if base.get("source"):
            row["source"] = base["source"]
        if base.get("url"):
            row["url"] = base["url"]
        items.append(row)
    return items


def _info_payload(refresh=False):
    when = _clock()
    items = _info_items(when)
    state = _load_state()
    signals = [i["id"] + "|" + i["body"] for i in items if i["kind"] == "signal"]
    seen = state.get("info_seen") or {}
    previous = seen.get("sig") or []
    changed = [s for s in signals if s not in previous]
    if refresh:
        state["info_seen"] = {"date": _day(when), "sig": signals}
        _save_state()
    return {"ok": True, "domain": SITE.get("domain"), "label": SITE.get("info_label") or "",
            "items": items, "refreshed_at": _stamp(when),
            "official_count": sum(1 for i in items if i["kind"] == "official"),
            "signal_count": sum(1 for i in items if i["kind"] == "signal"),
            "changed": len(changed)}


# ── 배너 ────────────────────────────────────────────────────────────────────
_BANNER_FILLER = ["배너로 걸어 줘", "배너로 걸어줘", "배너 걸어 줘", "배너 걸어줘",
                  "배너 올려 줘", "배너 올려줘", "이벤트 걸어 줘", "이벤트 걸어줘",
                  "배너 띄워 줘", "배너 띄워줘", "띄워 줘", "띄워줘", "걸어 줘", "걸어줘",
                  "올려 줘", "올려줘", "배너", "이벤트로", "대문에", "내 웹에",
                  "해 줘", "해줘", "부탁해", "보여 줘", "보여줘"]


def _parse_banner(say):
    text = _SPACE.sub(" ", str(say or "")).strip()
    for word in _BANNER_FILLER:
        text = text.replace(word, " ")
    text = _SPACE.sub(" ", text).strip(" ,.!?~·\"'“”‘’")
    return text[:40]


def _set_banner(title, off=False):
    state = _load_state()
    clean = str(title or "").strip()[:40]
    if off or not clean:
        state["banner"] = None
        _save_state()
        return None
    banner = {"on": True, "title": clean, "sub": "", "at": _stamp()}
    state["banner"] = banner
    _save_state()
    return banner


def _set_hero(title, lead):
    state = _load_state()
    state["hero"] = {"title": str(title or "").strip()[:40],
                     "lead": str(lead or "").strip()[:120]}
    _save_state()
    return state["hero"]


# ── 장부 (러브 올인원으로 넘기는 형식) ──────────────────────────────────────
def _ledger():
    state = _load_state()
    rows = []
    for one in state.get("inquiries") or []:
        said = one.get("say") or ""
        rows.append({"date": (one.get("at") or "")[:10],
                     "kind": "예약" if "예약" in said else "문의",
                     "item": said[:60], "amount": 0, "memo": one.get("name") or "",
                     "from": "손님"})
    for one in state.get("entries") or []:
        rows.append({"date": (one.get("at") or "")[:10], "kind": one.get("kind") or "매출",
                     "item": one.get("what") or "", "amount": int(one.get("amount") or 0),
                     "memo": "", "from": "사장님"})
    rows.sort(key=lambda row: row["date"], reverse=True)
    amount = 0
    for row in rows:
        amount += int(row.get("amount") or 0)
    return {"schema": LEDGER_SCHEMA,
            "site": {"name": SITE.get("name"), "industry": SITE.get("industry_label")},
            "exported_at": _stamp(), "book": "손님 문의·예약 + 사장님 매출·자재",
            "fields": {"date": "날짜", "kind": "종류", "item": "항목",
                       "amount": "금액", "memo": "메모", "from": "출처"},
            "summary": {"count": len(rows), "amount": amount}, "rows": rows}


def _ledger_csv():
    book = _ledger()
    lines = ["날짜,종류,항목,금액,메모,출처"]
    for row in book["rows"]:
        cells = [row["date"], row["kind"], row["item"], str(row["amount"]),
                 row["memo"], row["from"]]
        lines.append(",".join('"' + str(cell).replace('"', '""') + '"' for cell in cells))
    return "\r\n".join(lines) + "\r\n"


# ── 대문에 사장님 설정을 얹어 보냅니다 ──────────────────────────────────────
def _index_page(cookie_header):
    state = _load_state()
    today = _day()
    jar = _cookies(cookie_header)
    headers = {"Cache-Control": "no-store"}
    if jar.get("owner_visit") != today:
        visits = state.get("visits") or {}
        visits[today] = int(visits.get(today) or 0) + 1
        if len(visits) > 60:
            for stale in sorted(visits)[:-60]:
                visits.pop(stale, None)
        state["visits"] = visits
        _save_state()
        headers["Set-Cookie"] = "owner_visit=" + today + "; Path=/; Max-Age=86400; SameSite=Lax"
    banner = state.get("banner") or None
    hero = state.get("hero") or {}
    owner = {"banner": banner if (banner and banner.get("on")) else None,
             "title": (hero.get("title") or "").strip(),
             "lead": (hero.get("lead") or "").strip()}
    with open(os.path.join(ROOT, "index.html"), "r", encoding="utf-8") as fh:
        page = fh.read()
    # 대문 스크립트보다 먼저 읽혀야 하므로 </head> 앞에 넣습니다.
    inject = ("<script>window.__OWNER__ = "
              + json.dumps(owner, ensure_ascii=False).replace("</", "<\\/")
              + ";</script>\n</head>")
    return page.replace("</head>", inject, 1), headers


# ── 손님 문의 (열쇠 없이 들어오는 유일한 문) ────────────────────────────────
def _public_inquiry(raw, client):
    now = time.monotonic()
    hits = [t for t in _INQUIRY_HITS.get(client, []) if now - t < 3600]
    if len(hits) >= INQUIRY_PER_HOUR:
        return _jbody({"ok": False, "error": "too_many",
                       "message_ko": "잠깐 사이에 너무 많이 보냈습니다. 1시간 뒤 다시 해 주세요."}, 429)
    hits.append(now)
    _INQUIRY_HITS[client] = hits
    try:
        data = json.loads(raw.decode("utf-8") or "{}")
    except Exception:
        data = {}
    if not isinstance(data, dict):
        data = {}
    said = _SPACE.sub(" ", str(data.get("say") or "")).strip()[:MAX_INQUIRY]
    if not said:
        return _jbody({"ok": False, "message_ko": "하고 싶은 말을 먼저 적어 주세요."}, 422)
    state = _load_state()
    item = {"id": int(state.get("next_id") or 1), "at": _stamp(),
            "name": str(data.get("name") or "").strip()[:24], "say": said, "status": "new"}
    state["next_id"] = int(state.get("next_id") or 1) + 1
    inbox = state.get("inquiries") or []
    inbox.insert(0, item)
    state["inquiries"] = inbox[:MAX_STORED_INQUIRIES]
    _save_state()
    return _jbody({"ok": True, "message_ko": "문의를 남겼습니다. 사장님이 확인하고 연락드립니다."})


# ── 오늘 할 일 3줄 ──────────────────────────────────────────────────────────
def _today_payload():
    state = _load_state()
    when = _clock()
    today = _day(when)
    visits = state.get("visits") or {}
    inbox = state.get("inquiries") or []
    fresh = sum(1 for one in inbox if one.get("status") == "new")
    week = 0
    for key, value in visits.items():
        if key.startswith(today[:7]):
            week += int(value or 0)
    info = _info_payload(False)
    if info["changed"]:
        info_text = "공식 안내 %d건 · 오늘 바뀐 참고 신호 %d건" % (info["official_count"], info["changed"])
    else:
        info_text = "공식 안내 %d건 · 참고 신호 %d건" % (info["official_count"], info["signal_count"])
    book = _ledger()
    hero = state.get("hero") or {}
    return {"ok": True,
            "site": {"name": SITE.get("name"), "industry_label": SITE.get("industry_label"),
                     "domain": SITE.get("domain"), "info_label": SITE.get("info_label"),
                     "title": (hero.get("title") or "").strip() or SITE.get("name"),
                     "lead": (hero.get("lead") or "").strip() or SITE.get("tagline"),
                     "colors": SITE.get("colors")},
            "lines": [
                {"key": "inquiries", "count": fresh, "text": "새 문의 %d건 · 오늘 방문 %d명"
                 % (fresh, int(visits.get(today) or 0)), "go": "inquiries"},
                {"key": "info", "count": info["official_count"] + info["changed"],
                 "text": info_text, "go": "info"},
                {"key": "ledger", "count": book["summary"]["count"],
                 "text": "금액 합계 %s원" % format(book["summary"]["amount"], ","), "go": "ledger"},
            ],
            "visits": {"today": int(visits.get(today) or 0), "month": week},
            "inquiries": {"new": fresh, "total": len(inbox)},
            "ledger": {"count": book["summary"]["count"], "amount": book["summary"]["amount"]},
            "banner": state.get("banner")}


# ── 말로 시키기 (관리실) ────────────────────────────────────────────────────
ADMIN_SAY = [
    {"action": "banner_off", "words": ["배너내려", "배너내리", "배너꺼", "이벤트내려", "배너빼"]},
    {"action": "banner", "words": ["배너걸", "배너올", "이벤트걸", "배너띄", "배너달", "배너로"]},
    {"action": "inquiries", "words": ["문의", "예약보", "손님보", "새문의"]},
    {"action": "info", "words": ["정보", "소식", "시세", "트렌드", "물량", "규격"]},
    {"action": "ledger", "words": ["올인원", "장부", "매출", "자재", "세금"]},
    {"action": "copy", "words": ["대문", "문구", "제목", "소개고", "소개바꿔"]},
]


def _admin_say(say):
    said = str(say or "")[:MAX_SAY]
    if voice_blocked(said):
        return _jbody({"ok": False, "error": "voice_safety_lock", "lock": LOCK_ID,
                       "message_ko": BLOCKED_MESSAGE}, 403)
    if voice_external(said):
        return _jbody({"ok": False, "error": "voice_external_blocked", "lock": LOCK_ID,
                       "message_ko": EXTERNAL_MESSAGE}, 403)
    hay = _norm(said)
    for row in ADMIN_SAY:
        for word in row["words"]:
            if _norm(word) not in hay:
                continue
            action = row["action"]
            if action == "banner":
                title = _parse_banner(said)
                if not title:
                    return _jbody({"ok": False,
                                   "message_ko": "걸고 싶은 말을 같이 해 주세요. 예: 이번 주말 10% 할인."})
                banner = _set_banner(title)
                return _jbody({"ok": True, "action": "banner", "banner": banner,
                               "note_ko": "대문에 배너를 걸었습니다 — " + title})
            if action == "banner_off":
                _set_banner("", off=True)
                return _jbody({"ok": True, "action": "banner_off",
                               "note_ko": "배너를 내렸습니다. 손님 화면에서 바로 사라집니다."})
            notes = {"inquiries": "문의·예약으로 갑니다.",
                     "info": "정보 업그레이드 방을 엽니다.",
                     "ledger": "올인원으로 보낼 장부로 갑니다.",
                     "copy": "대문 문구를 고치는 자리로 갑니다."}
            return _jbody({"ok": True, "action": action, "note_ko": notes.get(action, "")})
    return _jbody({"ok": True, "action": "",
                   "note_ko": "아직 못 알아들었어요. 문의·정보 방·배너·장부 중 하나로 말해 주세요."})


# ── 관리실 문 열기 / 닫기 ───────────────────────────────────────────────────
def _owner_locked(client):
    now = time.time()
    tries = [t for t in _WRONG.get(client, []) if now - t < 600]
    _WRONG[client] = tries
    return len(tries) >= 5


def _login_page(error):
    page = LOGIN_PAGE
    if error:
        page = page.replace("__ERROR__", '<p class="err">' + error + "</p>")
    else:
        page = page.replace("__ERROR__", "")
    return 401, "text/html; charset=utf-8", page.encode("utf-8"), {"Cache-Control": "no-store"}


def _login(raw, client):
    if _owner_locked(client):
        return _jbody({"ok": False, "error": "owner_locked",
                       "message_ko": "열쇠를 여러 번 틀렸습니다. 5분 뒤 다시 넣어 주세요."}, 429)
    try:
        form = parse_qs(raw.decode("utf-8"))
    except Exception:
        form = {}
    key = (form.get("key") or [""])[0]
    if not _key_ok(key):
        _WRONG[client] = [t for t in _WRONG.get(client, []) if time.time() - t < 600] + [time.time()]
        left = max(0, 5 - len(_WRONG[client]))
        page = LOGIN_PAGE.replace(
            "__ERROR__",
            '<p class="err">열쇠가 맞지 않습니다. 다시 확인해 주세요. (남은 시도 %d번)</p>' % left)
        return 403, "text/html; charset=utf-8", page.encode("utf-8"), {"Cache-Control": "no-store"}
    _WRONG.pop(client, None)
    token = _open_session()
    cookie = ("%s=%s; Path=/; HttpOnly; SameSite=Lax; Max-Age=%d"
              % (SESSION_COOKIE, token, SESSION_SECONDS))
    return 303, "text/plain; charset=utf-8", b"", {"Location": "/admin", "Set-Cookie": cookie,
                                                  "Cache-Control": "no-store"}


# 일곱 겹 잠금 중 새 곳(중복 실행 방지 · 방어 모드)의 상태
_GUARD = threading.Lock()
_SEEN = {}
_TRIES = {}
_LOCKED = {}


def _norm(text):
    return NOISE.sub("", unicodedata.normalize("NFKC", str(text or "")).lower())


def voice_blocked(say):
    """위험한 말이면 그 말을 돌려줍니다 (아무것도 실행하지 않습니다)."""
    hay = _norm(say)
    if not hay:
        return ""
    for word in BLOCKED_WORDS:
        if word and word in hay:
            return word
    return ""


def voice_external(say):
    """말 속에 숨은 바깥 주소·스크립트."""
    low = str(say or "").lower()
    squashed = _norm(say)
    for pattern in EXTERNAL_PATTERNS:
        if all(ord(ch) < 128 for ch in pattern):
            if pattern in low:
                return pattern
        elif _norm(pattern) in squashed:
            return pattern
    return ""


def voice_action(say):
    """허락된 동작 목록에서만 찾습니다."""
    hay = _norm(say)
    if not hay:
        return ""
    for key in SAFE_ORDER:
        for word in SAFE_WORDS.get(key, []):
            if word and _norm(word) in hay:
                return key
    return ""


def _locked_for(client):
    now = time.monotonic()
    with _GUARD:
        until = _LOCKED.get(client)
        if until is None:
            return 0
        if now >= until:
            _LOCKED.pop(client, None)
            return 0
        return round(until - now, 1)


def _note_block(client):
    now = time.monotonic()
    with _GUARD:
        stamps = [t for t in _TRIES.get(client, []) if now - t < DEFENSE_WINDOW_SECONDS]
        stamps.append(now)
        if len(stamps) >= DEFENSE_TRY_LIMIT:
            _LOCKED[client] = now + DEFENSE_LOCK_SECONDS
            _TRIES[client] = []
            return {"locked": True, "seconds": DEFENSE_LOCK_SECONDS}
        _TRIES[client] = stamps
        return {"locked": False, "tries": len(stamps)}


def _cooldown_ok(client, say):
    now = time.monotonic()
    key = client + "|" + _norm(say)
    with _GUARD:
        last = _SEEN.get(key)
        if last is not None and now - last < COOLDOWN_SECONDS:
            return False
        _SEEN[key] = now
        return True


def voice_reply(say, client="-"):
    """(상태, 본문). 위험한 말은 무조건 403, 허락된 동작만 200."""
    say = str(say or "")[:MAX_SAY]
    left = _locked_for(client)
    if left:
        return 429, {"ok": False, "error": "voice_defense_lock", "lock": LOCK_ID,
                     "seconds": left, "say": say, "message_ko": DEFENSE_MESSAGE}
    hit = voice_blocked(say)
    if hit:
        state = _note_block(client)
        return 403, {"ok": False, "error": "voice_safety_lock", "lock": LOCK_ID,
                     "blocked_word": hit, "say": say, "defense": state,
                     "message_ko": DEFENSE_MESSAGE if state["locked"] else BLOCKED_MESSAGE}
    pattern = voice_external(say)
    if pattern:
        return 403, {"ok": False, "error": "voice_external_blocked", "lock": LOCK_ID,
                     "blocked_word": pattern, "say": say,
                     "message_ko": EXTERNAL_MESSAGE}
    action = voice_action(say)
    if not action:
        return 200, {"ok": True, "lock": LOCK_ID, "say": say, "action": "unknown",
                     "executed": False, "message_ko": UNKNOWN_MESSAGE}
    if not _cooldown_ok(client, say):
        return 200, {"ok": True, "lock": LOCK_ID, "say": say, "action": action,
                     "executed": False, "duplicate": True,
                     "message_ko": DUPLICATE_MESSAGE}
    return 200, {"ok": True, "lock": LOCK_ID, "say": say, "action": action,
                 "executed": True, "message_ko": DONE_KO.get(action, "")}



# ── 관리실 길잡이 ───────────────────────────────────────────────────────────
def _jbody(payload, status=200, headers=None):
    head = {"Cache-Control": "no-store"}
    head.update(headers or {})
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    return status, "application/json; charset=utf-8", body, head


def _need_key(cookie_header):
    if _session_ok(cookie_header):
        return None
    return _jbody({"ok": False, "error": "owner_key_needed",
                   "message_ko": "사장님 열쇠가 필요합니다. 관리실 문에서 열쇠를 넣어 주세요."}, 401)


def admin_get(path, query, cookie_header, client):
    if path in ("/admin", "/admin/"):
        if not _session_ok(cookie_header):
            page = LOGIN_PAGE.replace("__ERROR__", "")
            return 401, "text/html; charset=utf-8", page.encode("utf-8"), {"Cache-Control": "no-store"}
        return 200, "text/html; charset=utf-8", ADMIN_PAGE.encode("utf-8"), {"Cache-Control": "no-store"}
    missed = _need_key(cookie_header)
    if missed is not None:
        return missed
    if path == "/admin/api/today":
        return _jbody(_today_payload())
    if path == "/admin/api/inquiries":
        state = _load_state()
        return _jbody({"ok": True, "items": (state.get("inquiries") or [])[:50]})
    if path == "/admin/api/info":
        return _jbody(_info_payload(False))
    if path == "/admin/api/ledger":
        return _jbody(_ledger())
    if path == "/admin/api/ledger.csv":
        name = "ledger-" + _day().replace("-", "") + ".csv"
        body = ("\ufeff" + _ledger_csv()).encode("utf-8")
        return 200, "text/csv; charset=utf-8", body, {
            "Content-Disposition": 'attachment; filename="' + name + '"',
            "Cache-Control": "no-store"}
    return _jbody({"ok": False, "error": "not_found", "message_ko": "그런 자리는 없습니다."}, 404)


def admin_post(path, raw, content_type, cookie_header, client):
    if path == "/admin/login":
        return _login(raw, client)
    missed = _need_key(cookie_header)
    if missed is not None:
        return missed
    try:
        data = json.loads(raw.decode("utf-8") or "{}")
    except Exception:
        data = {}
    if not isinstance(data, dict):
        data = {}
    key = re.sub(r"/+$", "", path)
    key = key[len("/admin/api/"):] if key.startswith("/admin/api/") else ""
    if key == "logout":
        token = _cookies(cookie_header).get(SESSION_COOKIE) or ""
        with _STATE_LOCK:
            _SESSIONS.pop(token, None)
        return _jbody({"ok": True, "message_ko": "나왔습니다."},
                      headers={"Set-Cookie": SESSION_COOKIE + "=gone; Path=/; Max-Age=0; SameSite=Lax"})
    if key == "inquiries":
        state = _load_state()
        ident = data.get("id")
        status = str(data.get("status") or "new")
        if status not in ("new", "done", "hold"):
            status = "new"
        for one in state.get("inquiries") or []:
            if str(one.get("id")) == str(ident):
                one["status"] = status
                break
        _save_state()
        return _jbody({"ok": True, "items": (state.get("inquiries") or [])[:50]})
    if key == "site":
        _set_hero(data.get("title"), data.get("lead"))
        return _jbody({"ok": True, "site": _today_payload()["site"],
                       "message_ko": "내 웹에 바로 바뀌었습니다."})
    if key == "banner":
        title = data.get("title")
        if not str(title or "").strip():
            title = _parse_banner(data.get("say"))
        if not str(title or "").strip():
            return _jbody({"ok": False,
                           "message_ko": "걸고 싶은 말을 같이 적어 주세요. 예: 이번 주말 10% 할인."})
        banner = _set_banner(title)
        return _jbody({"ok": True, "banner": banner,
                       "note_ko": "내 웹 대문에 「" + banner["title"] + "」 배너를 걸었습니다."})
    if key == "banner/off":
        _set_banner("", off=True)
        return _jbody({"ok": True, "banner": None,
                       "note_ko": "배너를 내렸습니다. 손님 화면에서 바로 사라집니다."})
    if key in ("info", "info/refresh"):
        return _jbody(_info_payload(key.endswith("refresh")))
    if key == "apply":
        want = str(data.get("id") or "")
        for item in _info_items():
            if item["id"] != want:
                continue
            if not item.get("apply"):
                return _jbody({"ok": False,
                               "message_ko": "이 항목에는 걸 문구가 없습니다. 대문 문구를 직접 고쳐 주세요."})
            banner = _set_banner(item["apply"])
            return _jbody({"ok": True, "banner": banner,
                           "note_ko": "내 웹 대문에 「" + banner["title"] + "」을 걸었습니다."})
        return _jbody({"ok": False, "message_ko": "그 항목을 찾지 못했습니다. 다시 불러와 주세요."}, 404)
    if key == "entry":
        what = _SPACE.sub(" ", str(data.get("what") or "")).strip()[:40]
        if not what:
            return _jbody({"ok": False, "message_ko": "무엇인지 먼저 적어 주세요."}, 422)
        try:
            amount = max(0, int(float(data.get("amount") or 0)))
        except Exception:
            amount = 0
        state = _load_state()
        rows = state.get("entries") or []
        rows.insert(0, {"at": _stamp(), "kind": str(data.get("kind") or "매출")[:8],
                        "what": what, "amount": amount})
        state["entries"] = rows[:MAX_STORED_ENTRIES]
        _save_state()
        return _jbody({"ok": True, "book": _ledger()})
    if key == "say":
        return _admin_say(data.get("say"))
    return _jbody({"ok": False, "error": "not_found", "message_ko": "그런 자리는 없습니다."}, 404)



class Handler(BaseHTTPRequestHandler):
    server_version = "MyWeb/1.2"
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        parts = urlsplit(self.path)
        path = parts.path or "/"
        if path == "/healthz":
            self._json(200, {"ok": True, "status": "live",
                             "voice_safety_lock": "on", "voice_write": True,
                             "voice_layers": 7,
                             "admin": {"page": "/admin", "lock": "OWNER_SEAT_KEY",
                                       "features": 5, "owner_key_in_page": False}})
            return
        if path == "/voice":
            query = parse_qs(parts.query or "")
            say = (query.get("say") or [""])[0]
            status, body = voice_reply(say, self.client_address[0])
            self._json(status, body)
            return
        if path in ("/", "/index.html"):
            try:
                page, head = _index_page(self.headers.get("Cookie"))
            except OSError:
                self._send(500, "text/plain; charset=utf-8",
                           "index.html 파일이 없습니다.".encode("utf-8"))
                return
            self._send(200, "text/html; charset=utf-8", page.encode("utf-8"), head)
            return

        if path in ("/admin", "/admin/") or path.startswith("/admin/"):
            status, ctype, payload, head = admin_get(
                path, parts.query, self.headers.get("Cookie"), self.client_address[0])
            self._send(status, ctype, payload, head)
            return

        self._send(404, "text/plain; charset=utf-8", "찾을 수 없습니다.".encode("utf-8"))

    def do_POST(self):
        path = (urlsplit(self.path).path or "/")
        try:
            length = int(self.headers.get("content-length") or 0)
        except Exception:
            length = 0
        raw = self.rfile.read(length) if 0 < length <= 65536 else b""
        if path == "/voice":
            try:
                payload = json.loads(raw.decode("utf-8") or "{}")
            except Exception:
                payload = {}
            if not isinstance(payload, dict):
                payload = {}
            status, body = voice_reply(payload.get("say"), self.client_address[0])
            self._json(status, body)
            return

        if path == "/api/inquiry":
            status, ctype, payload, head = _public_inquiry(raw, self.client_address[0])
            self._send(status, ctype, payload, head)
            return
        if path == "/admin/login" or path.startswith("/admin/"):
            status, ctype, payload, head = admin_post(
                path, raw, self.headers.get("Content-Type"),
                self.headers.get("Cookie"), self.client_address[0])
            self._send(status, ctype, payload, head)
            return

        self._send(404, "text/plain; charset=utf-8", "찾을 수 없습니다.".encode("utf-8"))

    def do_HEAD(self):
        path = urlsplit(self.path).path or "/"
        status = 200 if path in ("/", "/index.html", "/healthz") else 404
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _json(self, status, payload, headers=None):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send(status, "application/json; charset=utf-8", body, headers)

    def _send(self, status, ctype, body, headers=None):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    print("내 웹이 열렸습니다: http://127.0.0.1:%d" % PORT)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
