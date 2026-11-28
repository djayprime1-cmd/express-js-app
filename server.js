require("dotenv").config()
const jwt = require("jsonwebtoken")
const sanitizeHTML = require('sanitize-html')
const bcrypt = require("bcrypt")
const cookieparser = require("cookie-parser")
const express = require("express")
const db = require("better-sqlite3")("ourapp.db")
db.pragma("journal_mode = WAL")
//database setup here
const createtables = db.transaction(()=>{
    db.prepare(`
        CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username STRING NOT NULL UNIQUE,
        password STRING NOT NULL)`
         )
    .run()
    db.prepare(`
        CREATE TABLE IF NOT EXISTS posts(
         id INTEGER PRIMARY KEY AUTOINCREMENT,
         createdDate  TEXT,
         title STRING NOT NULL,
         body STRING NOT NULL,
         authorid INTEGER,
         FOREIGN KEY(authorid) REFERENCES users(id))
        `).run()
})
createtables()
const tables = db.prepare("SELECT name FROM sqlite_master WHERE type ='table';").all()
console.log("existing tables in data base :",tables)
const app = express()

app.engine('ejs',require('ejs').__express);
app.set("view engine","ejs");
app.use(express.urlencoded({extended :false}))
app.use(express.static("public"))
app.use(cookieparser())

app.use(function(req,res,next){
    res.locals.errors = []
    //try to decode incoming cookie
    try {
        const decoded =jwt.verify(req.cookies.oursimpleapp,process.env.JWTSECRET)
        req.user =decoded
    } catch (err) {
       // console.log("JWT Error",err.message)
        req.user =false
    }
    res.locals.user = req.user
 // console.log(req.user)
    
    next()
})
app.get("/",(req, res)=>{
    if(req.user){
        const poststatement = db.prepare("SELECT* FROM posts WHERE id =?")
        const post = poststatement.all(req.user.userid)
        return res.render("dashboard",{post})

    }
    res.render("homepage") 
})
function  mustbeloggedin(req,res,next){
    if(req.user){
        return next()
    }
    return res.redirect("/")
}
app.get("/create-post",mustbeloggedin,(req,res)=>{
    res.render("create-post")
})

 function sharedpostvalidation(req){
    const errors = []
    if (typeof req.body.title !== "string") req.body.title = ""
    if (typeof req.body.body !== "string") req.body.body = ""

    //sanitize
req.body.title =sanitizeHTML(req.body.title.trim(), {allowedTags: [], alowedAttributes:{}})
req.body.body =sanitizeHTML(req.body.body.trim(), {allowedTags: [], alowedAttributes:{}})
if (!req.body.title) errors.push("you must provide a title")
 return errors
}

app.post("/create-post",mustbeloggedin,(req,res)=>{
  
    const errors = sharedpostvalidation(req)
    if (errors.length){
        return res.render("create-post",{errors})
    }
    //save to data base
 const ourstatement = db.prepare("INSERT INTO posts(title,body,authorid,createdDate) VALUES (?,?,?,?)")
 const result = ourstatement.run(req.body.title,req.body.body,req.user.userid,new Date().toISOString())

const  getpostatement = db.prepare("SELECT * FROM posts WHERE ROWID =?")
const getpost = getpostatement.get(result.lastInsertRowid)
  res.redirect(`/post/${getpost.id}`)
})





app.get("/login",(req,res)=>{
    res.render("login")
})
app.get("/signup",(req,res)=>{
    res.render("signup")
})
app.get("/logout",(req,res)=>{
    res.clearCookie("oursimpleapp")
    res.redirect("/")
})
app.get("/post/:id",(req,res) =>{
    const statement = db.prepare("SELECT posts.*,users.username FROM posts INNER JOIN users ON posts.authorid = users.id WHERE posts.id  = ?")
    const post = statement.get(req.params.id)
    
    if (!post){
     res.redirect("/")
    }
    res.render("single-post",{post})
})
app.post("/login",(req,res)=>{
      let errors = []
if(typeof req.body.username !== "string")req.body.username =""
if(typeof req.body.password !== "string")req.body.password=""

if(req.body.username.trim =="") errors =["invalid username/password"]
if(req.body.password =="") errors = ["invalid username/password"]
 
if (errors.length){
       return res.render("/",{errors})
        }
 const userInQuestionstatment = db.prepare("SELECT * FROM users WHERE username = ?")
 const userInQuestion = userInQuestionstatment.get(req.body.username) 
 if (!userInQuestion){
    errors = ["invalid username/password"]
    return res.render("login",{errors})
 }  
 const matchornot = bcrypt.compareSync(req.body.password,userInQuestion.password)
 if(!matchornot){
    errors = ["invalid username/password"]
    return res.render("login",{errors})
 }
 //give cookie and redirect

const ourtokenvalue =jwt.sign({exp:Math.floor(Date.now()/1000)+60*60*24 ,skycolor:"blue",userid: userInQuestion.id,username: userInQuestion.username},process.env.JWTSECRET)


res.cookie("oursimpleapp",ourtokenvalue,{
    httpOnly: true,
    secure: true,
    samesite: "strict",
    maxAge: 1000*60*60*24
})
   res.redirect("/")
 })

app.post("/register",(req,res)=>{
     const errors = []
if(typeof req.body.username !== "string")req.body.username =""
if(typeof req.body.password !== "string")req.body.password=""
 req.body.username= req.body.username.trim()
 if(!req.body.username) errors.push("you must provide a username.")
 if(req.body.username &&req.body.username.length<3) errors.push(" username must be aleast 3 characters long")
 if(req.body.username && req.body.username.length>10) errors.push(" username must not exceed 10 characters")
 if(req.body.username && !req.body.username.match(/[a-zA-Z0-9]+$/)) errors.push(" username cannot have special characters")
//Check if username already exits
const usernamestatement = db.prepare ("SELECT * FROM users WHERE  username = ?")
const usenamechecheck = usernamestatement.get(req.body.username)
 
if (usenamechecheck) errors.push(" that username is  already taken")

if(!req.body.password) errors.push("you must provide a password.")
 if(req.body.password &&req.body.password.length<8) errors.push(" password must be aleast 8 characters long")
 if(req.body.password && req.body.password.length>70) errors.push(" password must not exceed 10 characters")

    if(errors.length){
    return res.render("homepage",{errors})
 }else{
 
 }
   
//save user in database
const salt = bcrypt.genSaltSync(10)
req.body.password =bcrypt.hashSync(req.body.password, salt)
const dataacollect = db.prepare("INSERT INTO users (username,password) VALUES(?,?)")
const result = dataacollect.run(req.body.username,req.body.password)

const lookup = db.prepare("SELECT * FROM users WHERE ROWID = ?")
const ouruser = lookup.get(result.lastInsertRowid)
//log the user in using a cookie


const ourtokenvalue =jwt.sign({exp:Math.floor(Date.now()/1000)+60*60*24 ,skycolor:"blue",userid: ouruser.id,username: ouruser.username},process.env.JWTSECRET)


res.cookie("oursimpleapp",ourtokenvalue,{
    httpOnly: true,
    secure: true,
    samesite: "strict",
    maxAge: 1000*60*60*24
})
   res.redirect("/")
 })
app.listen(3000, ()=>{
    console.log('server is running')
});