// ================= CONFIG =================
const OTP_ROTATION_TIME = 30000; // 30 sec
const MASTER_VALIDITY = 5 * 60 * 1000; // 5 min
const SESSION_DURATION = 2 * 60 * 1000; // 2 min
const IDLE_LIMIT = 60 * 1000; // 1 min
const MAX_ATTEMPTS = 3;

// ================= GLOBAL STATE =================
let currentOTP = "";
let otpStartTime = 0;
let masterStartTime = Date.now();
let timerInterval;
let masterInterval;
let idleTimer;

let score = parseInt(localStorage.getItem("score")) || 0;

// ================= INIT =================
window.onload = function() {
    updateScore();
    loadLogs();
    restoreLock();
    generateOTP();
    startIdleTracking();
    monitorSession();
};

// ================= CUSTOM OTP ALGORITHM =================
function generateOTP() {
    if (Date.now() - masterStartTime > MASTER_VALIDITY) {
        masterStartTime = Date.now();
    }

    const entropy = crypto.getRandomValues(new Uint32Array(1))[0];
    const timeSlice = Math.floor(Date.now() / OTP_ROTATION_TIME);
    const raw = entropy.toString(36) + timeSlice.toString(36);
    
    currentOTP = hashCode(raw).toString(36).substring(0,6).toUpperCase();

    otpStartTime = Date.now();
    document.getElementById("otpDisplay").innerText = currentOTP;

    startRotationTimer();
}

// Simple custom hash
function hashCode(str) {
    let hash = 0;
    for (let i=0;i<str.length;i++) {
        hash = ((hash<<5)-hash)+str.charCodeAt(i);
        hash |= 0;
    }
    return Math.abs(hash);
}

// ================= TIMERS =================
function startRotationTimer() {
    clearInterval(timerInterval);
    timerInterval = setInterval(()=>{
        let remaining = 30 - Math.floor((Date.now()-otpStartTime)/1000);
        document.getElementById("timer").innerText = remaining;

        let masterLeft = 300 - Math.floor((Date.now()-masterStartTime)/1000);
        document.getElementById("masterTimer").innerText = masterLeft;

        if(remaining <= 0){
            logEvent("OTP Expired",-3);
            generateOTP();
        }

        if(masterLeft <= 0){
            masterStartTime = Date.now();
            generateOTP();
        }

    },1000);
}

// ================= VERIFY OTP =================
function verifyOTP(){
    if(isLocked()) return;

    const input = document.getElementById("otpInput").value;

    if(Date.now() - masterStartTime > MASTER_VALIDITY){
        logEvent("OTP Expired",-3);
        return;
    }

    let used = JSON.parse(localStorage.getItem("usedOTPs")) || [];

    if(used.includes(input)){
        logEvent("Replay Attack Detected",-5);
        return;
    }

    if(input === currentOTP){
        used.push(input);
        localStorage.setItem("usedOTPs",JSON.stringify(used));
        logEvent("Successful OTP Verification",+10);
        resetAttempts();
        createSession();
    } else {
        logEvent("Failed OTP Attempt",-5);
        trackAttempts();
    }
}

// ================= LOCK LOGIC =================
function trackAttempts(){
    let attempts = parseInt(localStorage.getItem("attempts")) || 0;
    attempts++;
    localStorage.setItem("attempts",attempts);

    if(attempts>=MAX_ATTEMPTS){
        let lockTime = Math.pow(2,attempts)*1000;
        let lockUntil = Date.now()+lockTime;
        localStorage.setItem("lockUntil",lockUntil);
        logEvent("Account Lock Triggered",-15);
        restoreLock();
    }
}

function isLocked(){
    let lockUntil = localStorage.getItem("lockUntil");
    if(lockUntil && Date.now()<lockUntil){
        restoreLock();
        return true;
    }
    return false;
}

function restoreLock(){
    let interval=setInterval(()=>{
        let lockUntil = localStorage.getItem("lockUntil");
        if(!lockUntil){clearInterval(interval); return;}
        let left = Math.floor((lockUntil-Date.now())/1000);
        if(left<=0){
            localStorage.removeItem("lockUntil");
            localStorage.removeItem("attempts");
            document.getElementById("lockStatus").innerText="";
            clearInterval(interval);
        } else {
            document.getElementById("lockStatus").innerText="Locked: "+left+"s";
        }
    },1000);
}

function resetAttempts(){
    localStorage.removeItem("attempts");
}

// ================= SESSION TOKEN =================
function createSession(){
    const payload = {
        created: Date.now(),
        expires: Date.now()+SESSION_DURATION,
        random: crypto.getRandomValues(new Uint32Array(1))[0]
    };

    payload.signature = hashCode(JSON.stringify(payload));

    localStorage.setItem("session",btoa(JSON.stringify(payload)));
    document.getElementById("sessionStatus").innerText="Active";
}

function monitorSession(){
    setInterval(()=>{
        let token = localStorage.getItem("session");
        if(!token) return;

        let data = JSON.parse(atob(token));

        if(hashCode(JSON.stringify({
            created:data.created,
            expires:data.expires,
            random:data.random
        })) !== data.signature){
            logout();
            return;
        }

        if(Date.now()>data.expires){
            logEvent("Session Timeout",-8);
            logout();
        }
    },1000);
}

function logout(){
    if(localStorage.getItem("session")){
        logEvent("Proper Logout",+5);
    }
    localStorage.removeItem("session");
    document.getElementById("sessionStatus").innerText="Not Logged In";
}

// ================= IDLE LOGOUT =================
function startIdleTracking(){
    document.onmousemove=resetIdle;
    document.onkeydown=resetIdle;
    document.onclick=resetIdle;
    resetIdle();
}

function resetIdle(){
    clearTimeout(idleTimer);
    idleTimer=setTimeout(()=>{
        if(localStorage.getItem("session")){
            logEvent("Session Timeout",-8);
            logout();
        }
    },IDLE_LIMIT);
}

// ================= LOGGING & SCORE =================
function logEvent(event,change){
    score+=change;
    localStorage.setItem("score",score);

    let logs = JSON.parse(localStorage.getItem("logs"))||[];
    logs.unshift({event,time:new Date().toLocaleString(),change});
    localStorage.setItem("logs",JSON.stringify(logs));

    updateScore();
    loadLogs();
}

function loadLogs(){
    let logs = JSON.parse(localStorage.getItem("logs"))||[];
    let list=document.getElementById("logList");
    list.innerHTML="";
    logs.forEach(l=>{
        let li=document.createElement("li");
        li.innerText=`[${l.time}] ${l.event} (${l.change})`;
        list.appendChild(li);
    });
}

function updateScore(){
    document.getElementById("scoreDisplay").innerText=score;
    let status="Safe";
    if(score<0) status="Warning";
    if(score<-20) status="Critical";
    document.getElementById("scoreStatus").innerText=status;
}