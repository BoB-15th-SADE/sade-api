const express = require('express');
const app = express();
// 회원 목록 조회
app.get('/회원/목록', (req, res) => res.json({ 이름: '홍길동' }));
module.exports = app;
