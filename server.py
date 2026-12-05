"""Локальный стенд CRM 1СЕО. Python 3.11+."""
import json
import calendar
import hashlib
import hmac
import os
import secrets
import sqlite3
import sys
import time
from contextlib import closing
from datetime import date, timedelta
from html import escape
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parent
DB = Path(os.environ.get("CRM_DB", str(ROOT / "crm.sqlite3")))
PORT = int(os.environ.get("CRM_PORT", "8765"))
CONTENT = json.loads((ROOT / "materials.json").read_text(encoding="utf-8-sig"))
TOPICS = [(title,material,q,choices,correct)
          for (title,material),quiz in zip(CONTENT["articles"],CONTENT["quizzes"])
          for q,choices,correct in quiz]
PILOT = [
 ("Первый день", "Проверить рабочие доступы и согласовать с наставником индивидуальные цели."),
 ("Первая неделя", "По учебной вакансии подготовить профиль кандидата и согласовать критерии отбора."),
 ("Первый месяц", "Составить поисковый запрос и обосновать подбор трёх учебных профилей."),
 ("Второй месяц", "Провести учебное интервью и передать наставнику структурированную обратную связь."),
 ("Третий месяц", "Подготовить отчёт о работе над учебной вакансией и обсудить итоги.")
]

def connection():
    db = sqlite3.connect(DB, timeout=10)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    return db

def password_hash(password):
    salt = secrets.token_bytes(16)
    return salt.hex() + ":" + hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 310000).hex()

def matches(password, stored):
    salt, digest = stored.split(":")
    return hmac.compare_digest(hashlib.pbkdf2_hmac("sha256",password.encode(),bytes.fromhex(salt),310000).hex(),digest)

def init():
    with closing(connection()) as db, db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, login TEXT UNIQUE COLLATE NOCASE, name TEXT NOT NULL, password TEXT NOT NULL, role TEXT CHECK(role IN ('hr','mentor','employee')), mentor INTEGER REFERENCES users, start TEXT, job TEXT, decision TEXT, reason TEXT, decided_by INTEGER REFERENCES users, decided_on TEXT);
        CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, uid INTEGER REFERENCES users, csrf TEXT, expires INTEGER);
        CREATE TABLE IF NOT EXISTS tasks(id INTEGER PRIMARY KEY, uid INTEGER REFERENCES users, title TEXT NOT NULL, due TEXT NOT NULL, submission TEXT DEFAULT '', feedback TEXT DEFAULT '', state TEXT DEFAULT 'Назначена');
        CREATE TABLE IF NOT EXISTS attempts(id INTEGER PRIMARY KEY, uid INTEGER REFERENCES users, topic INTEGER, correct INTEGER, created TEXT DEFAULT CURRENT_TIMESTAMP);
        """)
        if not db.execute("SELECT id FROM users WHERE role='hr'").fetchone():
            pwd = secrets.token_urlsafe(15)
            db.execute("INSERT INTO users(login,name,password,role) VALUES('hr','HR-менеджер',?,'hr')",(password_hash(pwd),))
            print("Первый вход: hr /",pwd, flush=True)

def end_date(start):
    month = start.month + 3
    year = start.year + (month-1)//12
    month = (month-1)%12+1
    return date(year,month,min(start.day,calendar.monthrange(year,month)[1]))

def e(value):
    return escape(str(value), quote=True)

def field(name,label,kind="text"):
    return f'<label>{label}<input required maxlength="2000" type="{kind}" name="{name}"></label>'

def memo(name,label):
    return f'<label>{label}<textarea name="{name}" required maxlength="4000"></textarea></label>'

class Denied(Exception): pass

class Handler(BaseHTTPRequestHandler):
    def send(self,status,body,cookie=None):
        data=('<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>1СЕО · Общая CRM</title><style>*{box-sizing:border-box}body{max-width:980px;margin:auto;padding:20px;background:#f4f6fb;color:#252f48;font:16px/1.5 Segoe UI,Arial,sans-serif}header{background:#32469f;color:white;padding:22px;border-radius:12px;font-size:1.5rem;font-weight:bold}article,section,details{padding:18px;background:white;border-radius:12px;margin:12px 0}label{display:block;margin:10px 0}input,textarea,select,button{display:block;font:inherit;max-width:100%;padding:8px;border:1px solid #abb5c9;border-radius:6px}textarea{width:100%}button{background:#394eae;color:white;cursor:pointer}a{color:#304aa7}summary{cursor:pointer;font-weight:bold}p{white-space:pre-wrap;overflow-wrap:anywhere}</style><header>1СЕО · Общая CRM</header><main>'+body+'</main></html>').encode()
        self.send_response(status)
        self.send_header("Content-Type","text/html; charset=utf-8")
        self.send_header("Cache-Control","no-store")
        self.send_header("X-Content-Type-Options","nosniff")
        self.send_header("Content-Security-Policy","default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
        if cookie:self.send_header("Set-Cookie",cookie)
        self.send_header("Content-Length",str(len(data)))
        self.end_headers(); self.wfile.write(data)

    def form(self,action,inner,button):
        return f'<form method="post" action="/{action}"><input type="hidden" name="csrf" value="{self.csrf}">{inner}<button>{button}</button></form>'

    def session(self,db):
        cookies=SimpleCookie()
        cookies.load(self.headers.get("Cookie",""))
        token=cookies["sid"].value if "sid" in cookies else ""
        row=db.execute("SELECT u.*,s.csrf FROM sessions s JOIN users u ON u.id=s.uid WHERE s.token=? AND expires>?",(hashlib.sha256(token.encode()).hexdigest(),time.time())).fetchone()
        self.csrf=row["csrf"] if row else ""
        return row

    def redirect(self,cookie=None):
        self.send_response(303); self.send_header("Location","/")
        if cookie:self.send_header("Set-Cookie",cookie)
        self.end_headers()

    def do_GET(self):
        if self.path!="/":return self.send(404,"Страница не найдена")
        with closing(connection()) as db:
            u=self.session(db)
            if not u:return self.send(200,"<section><h1>Вход в CRM</h1>"+self.form("login",field("login","Логин")+field("password","Пароль","password"),"Войти")+"</section>")
            self.send(200,self.dashboard(db,u))

    def dashboard(self,db,u):
        role=u["role"]
        out=[f'<h1>{e(u["name"])}</h1>',self.form("logout","","Выйти")]
        if role=="hr":
            mentors=db.execute("SELECT id,name FROM users WHERE role='mentor' ORDER BY name").fetchall()
            common=field("name","Имя и фамилия")+field("login","Логин")+field("password","Начальный пароль (от 10 символов)","password")
            out.append("<details><summary>Добавить наставника</summary>"+self.form("mentor",common,"Создать")+"</details>")
            if mentors:
                options="".join(f'<option value="{m["id"]}">{e(m["name"])}</option>' for m in mentors)
                out.append('<details><summary>Добавить сотрудника</summary>'+self.form("employee",common+field("job","Должность")+field("start","Дата выхода","date")+f'<label>Наставник<select name="mentor">{options}</select></label><label>План<select name="plan"><option value="seo">SEO-специалист · ежедневные задачи</option><option value="empty">Индивидуальный план</option><option value="pilot">Младший рекрутер · учебный пример</option></select></label>',"Создать карточку")+"</details>")
            else:out.append("<p>Для создания первой карточки добавьте наставника.</p>")
        sql="SELECT * FROM users WHERE role='employee'"
        params=()
        if role=="mentor":sql+=" AND mentor=?";params=(u["id"],)
        if role=="employee":sql+=" AND id=?";params=(u["id"],)
        for p in db.execute(sql+" ORDER BY name",params):
            pid=p["id"]
            hidden=f'<input type="hidden" name="employee" value="{pid}">'
            active=not p["decision"]
            mentor=db.execute("SELECT name FROM users WHERE id=?",(p["mentor"],)).fetchone()[0]
            out.append(f'<section><h2>{e(p["name"])}</h2><p>{e(p["job"])} · Наставник: {e(mentor)}<br>Срок: {p["start"]} — {end_date(date.fromisoformat(p["start"]))}</p>')
            if active and role=="hr":out.append("<details><summary>Назначить задачу</summary>"+self.form("task",hidden+memo("title","Задание и ожидаемый результат")+field("due","Срок","date"),"Назначить")+"</details>")
            for t in db.execute("SELECT * FROM tasks WHERE uid=? ORDER BY due,id",(pid,)):
                tid=f'<input type="hidden" name="task" value="{t["id"]}">'
                out.append(f'<article><b>{e(t["title"])}</b><p>{t["due"]} · {e(t["state"])}</p>')
                if t["submission"]:out.append("<p>Результат: "+e(t["submission"])+"</p>")
                if t["feedback"]:out.append("<p>Отзыв: "+e(t["feedback"])+"</p>")
                if active and role=="hr":
                    out.append('<details><summary>Редактировать задачу</summary>'+self.form("edit",tid+f'<label>Задание<textarea name="title" required maxlength="4000">{e(t["title"])}</textarea></label><label>Срок<input type="date" name="due" required value="{t["due"]}"></label>',"Сохранить")+'</details>')
                if active and role=="employee" and t["state"] in ("Назначена","На доработке"):out.append(self.form("submit",tid+memo("text","Результат или ссылка"),"Сдать наставнику"))
                if active and role=="mentor" and t["state"]=="На проверке":out.append(self.form("review",tid+memo("text","Комментарий")+'<select aria-label="Решение" name="state"><option>Принята</option><option>На доработке</option></select>',"Сохранить отзыв"))
                out.append("</article>")
            out.append("<details><summary>База знаний и тесты</summary>")
            for k,(title,material,q,options,answer) in enumerate(TOPICS):
                out.append(f"<h3>{title}</h3><p>{material}</p>")
                last=db.execute("SELECT correct FROM attempts WHERE uid=? AND topic=? ORDER BY id DESC LIMIT 1",(pid,k)).fetchone()
                if last:out.append("<p>Последняя попытка: "+("верно" if last[0] else "требуется повторение")+"</p>")
                if active and role=="employee":
                    choices="".join(f'<label><input required type="radio" name="answer" value="{j}">{v}</label>' for j,v in enumerate(options))
                    out.append(self.form("quiz",f'<input type="hidden" name="topic" value="{k}"><b>{q}</b>'+choices,"Проверить"))
            out.append("</details>")
            if not active:
                author=db.execute("SELECT name FROM users WHERE id=?",(p["decided_by"],)).fetchone()[0]
                out.append(f'<p>{e(p["decision"])} · {p["decided_on"]} · {e(author)}<br>{e(p["reason"])}</p>')
            elif role=="hr":out.append('<details><summary>Завершить испытательный срок</summary>'+self.form("finish",hidden+'<select aria-label="Итог" name="decision"><option>Пройден</option><option>Не пройден</option></select>'+memo("reason","Обоснование окончательного решения"),"Зафиксировать итог")+"</details>")
            out.append("</section>")
        return "".join(out)

    def do_POST(self):
        try:
            if self.headers.get("Sec-Fetch-Site")=="cross-site":raise Denied()
            length=int(self.headers.get("Content-Length","0"))
            if not 0<length<=65536:raise ValueError()
            data=parse_qs(self.rfile.read(length).decode(),max_num_fields=20)
            def val(key):
                v=data[key][0].strip()
                if not v or len(v)>4000:raise ValueError()
                return v
            with closing(connection()) as db, db:
                db.execute("BEGIN IMMEDIATE")
                action=self.path.lstrip("/")
                if action=="login":
                    u=db.execute("SELECT * FROM users WHERE login=?",(val("login"),)).fetchone()
                    if not u or not matches(val("password"),u["password"]):raise Denied()
                    token=secrets.token_urlsafe(32)
                    db.execute("DELETE FROM sessions WHERE expires<=?",(time.time(),))
                    db.execute("INSERT INTO sessions VALUES(?,?,?,?)",(hashlib.sha256(token.encode()).hexdigest(),u["id"],secrets.token_urlsafe(24),int(time.time())+28800))
                    db.commit();return self.redirect("sid="+token+"; Path=/; HttpOnly; SameSite=Strict")
                u=self.session(db)
                if not u or not hmac.compare_digest(val("csrf"),self.csrf):raise Denied()
                role=u["role"]
                if action=="logout":
                    db.execute("DELETE FROM sessions WHERE csrf=?",(self.csrf,))
                elif action in ("mentor","employee") and role=="hr":
                    password=val("password")
                    if len(password)<10:raise ValueError()
                    mentor=start=job=None
                    if action=="employee":
                        mentor=int(val("mentor"));start=date.fromisoformat(val("start"));job=val("job")
                        if not db.execute("SELECT id FROM users WHERE id=? AND role='mentor'",(mentor,)).fetchone():raise ValueError()
                    pid=db.execute("INSERT INTO users(login,name,password,role,mentor,start,job) VALUES(?,?,?,?,?,?,?)",(val("login"),val("name"),password_hash(password),action,mentor,start.isoformat() if start else None,job)).lastrowid
                    if action=="employee" and val("plan")=="seo":
                        items=[item for week in CONTENT["weeks"] for item in week[1:]]
                        day=start
                        index=0
                        while day<=end_date(start):
                            if day.weekday()<5:
                                title=items[index] if index<len(items) else "Подготовить материалы к итоговой встрече и согласовать дальнейшие шаги."
                                db.execute("INSERT INTO tasks(uid,title,due) VALUES(?,?,?)",(pid,title,day.isoformat()))
                                index+=1
                            day+=timedelta(days=1)
                    if action=="employee" and val("plan")=="pilot":
                        for (stage,title),due in zip(PILOT,[start,start+timedelta(days=4),start+timedelta(days=25),start+timedelta(days=55),end_date(start)]):
                            db.execute("INSERT INTO tasks(uid,title,due) VALUES(?,?,?)",(pid,stage+" · "+title,due.isoformat()))
                elif action in ("task","finish") and role=="hr":
                    p=db.execute("SELECT * FROM users WHERE id=? AND role='employee' AND decision IS NULL",(val("employee"),)).fetchone()
                    if not p:raise Denied()
                    if action=="task":
                        due=date.fromisoformat(val("due"))
                        if not date.fromisoformat(p["start"])<=due<=end_date(date.fromisoformat(p["start"])):raise ValueError()
                        db.execute("INSERT INTO tasks(uid,title,due) VALUES(?,?,?)",(p["id"],val("title"),due.isoformat()))
                    else:
                        decision=val("decision")
                        if decision not in ("Пройден","Не пройден"):raise ValueError()
                        db.execute("UPDATE users SET decision=?,reason=?,decided_by=?,decided_on=? WHERE id=?",(decision,val("reason"),u["id"],date.today().isoformat(),p["id"]))
                elif action=="edit" and role=="hr":
                    t=db.execute("SELECT u.start FROM tasks t JOIN users u ON u.id=t.uid WHERE t.id=? AND u.decision IS NULL",(val("task"),)).fetchone()
                    if not t:raise Denied()
                    due=date.fromisoformat(val("due")); start=date.fromisoformat(t["start"])
                    if not start<=due<=end_date(start):raise ValueError()
                    db.execute("UPDATE tasks SET title=?, due=? WHERE id=?",(val("title"),due.isoformat(),val("task")))
                elif action in ("submit","review"):
                    t=db.execute("SELECT t.*,u.mentor FROM tasks t JOIN users u ON u.id=t.uid WHERE t.id=? AND u.decision IS NULL",(val("task"),)).fetchone()
                    if not t:raise Denied()
                    if action=="submit" and role=="employee" and t["uid"]==u["id"] and t["state"] in ("Назначена","На доработке"):
                        db.execute("UPDATE tasks SET submission=?,state='На проверке' WHERE id=?",(val("text"),t["id"]))
                    elif action=="review" and role=="mentor" and t["mentor"]==u["id"] and t["state"]=="На проверке" and val("state") in ("Принята","На доработке"):
                        db.execute("UPDATE tasks SET feedback=?,state=? WHERE id=?",(val("text"),val("state"),t["id"]))
                    else:raise Denied()
                elif action=="quiz" and role=="employee" and not u["decision"]:
                    k=int(val("topic")); answer=int(val("answer"))
                    if not 0<=k<len(TOPICS) or not 0<=answer<len(TOPICS[k][3]):raise ValueError()
                    db.execute("INSERT INTO attempts(uid,topic,correct) VALUES(?,?,?)",(u["id"],k,int(answer==TOPICS[k][4])))
                else:raise Denied()
                db.commit()
            self.redirect()
        except Denied:self.send(403,'Действие недоступно или данные входа неверны. <a href="/">Вернуться</a>')
        except (ValueError, KeyError, OverflowError, sqlite3.IntegrityError):self.send(400,'Проверьте поля, уникальность логина и даты испытательного срока. <a href="/">Вернуться</a>')

if __name__=="__main__":
    if len(sys.argv)==3 and sys.argv[1]=="backup":
        target=Path(sys.argv[2])
        if target.exists() or not DB.exists():sys.exit("Проверьте исходную базу и новое имя копии")
        with closing(connection()) as src, closing(sqlite3.connect(target)) as dst:src.backup(dst)
    else:
        init()
        print(f"Откройте http://127.0.0.1:{PORT}/ · Для остановки нажмите Ctrl+C",flush=True)
        ThreadingHTTPServer(("127.0.0.1",PORT),Handler).serve_forever()

