/**
 * SafeTag Express 서버 앱
 * 모든 라우트와 미들웨어를 통합하는 메인 서버 파일
 */

const express = require('express');
const cors = require('cors');
const dotenv = require('dotenv');
const path = require('path');
const helmet = require('helmet');

// 환경 변수 로드 및 검증
try {
    require('dotenv-safe').config({
        allowEmptyValues: false,
        example: '.env.example'
    });
} catch (error) {
    // .env.example이 없으면 일반 dotenv 사용
    dotenv.config();
}

// 개발 환경용 기본값 설정
if (!process.env.NODE_ENV || process.env.NODE_ENV === 'development') {
    process.env.NODE_ENV = 'development';
    
    // 필수 환경 변수 기본값 설정
    if (!process.env.JWT_SECRET) {
        process.env.JWT_SECRET = 'safetag_jwt_secret_key_2025_development_minimum_32_chars';
        console.log('⚠️  JWT_SECRET이 설정되지 않아 기본값을 사용합니다. (개발 환경)');
    }
    if (!process.env.DB_HOST) {
        process.env.DB_HOST = 'localhost';
    }
    if (!process.env.DB_USER) {
        process.env.DB_USER = 'root';
    }
    if (!process.env.DB_NAME) {
        process.env.DB_NAME = 'safetag_db';
    }
    if (!process.env.PORT) {
        process.env.PORT = '3000';
    }
}

// 환경 변수 검증 (개발 환경에서는 완화)
const { validateEnv, printEnvStatus } = require('./utils/env-validator');
try {
    validateEnv();
    if (process.env.NODE_ENV === 'development') {
        printEnvStatus();
    }
} catch (error) {
    console.warn('⚠️  환경 변수 검증 경고:', error.message);
    console.warn('⚠️  개발 환경용 기본값을 사용하여 서버를 계속 시작합니다...');
    console.warn('');
}

// 데이터베이스 연결
const db = require('./config/database');

// 라우트
const healthRoutes = require('./routes/health.routes');
const authRoutes = require('./routes/auth.routes');
const enforcementRoutes = require('./routes/enforcement.routes');
const paymentRoutes = require('./routes/payment.routes');
const adminRoutes = require('./routes/admin.routes');
const rewardRoutes = require('./routes/reward.routes');
const tagRoutes = require('./routes/tag.routes');
const userRoutes = require('./routes/user.routes');
const uploadRoutes = require('./routes/upload.routes');

// Express 앱 생성
const app = express();
const PORT = process.env.PORT || 3000;

// ============================================================================
// 미들웨어 설정
// ============================================================================

// 보안 헤더 설정 (가장 먼저 적용)
app.use(helmet({
    contentSecurityPolicy: {
        directives: {
            defaultSrc: ["'self'"],
            styleSrc: ["'self'", "'unsafe-inline'"],
            scriptSrc: ["'self'", "'unsafe-inline'"],
            imgSrc: ["'self'", "data:", "https:"],
            connectSrc: ["'self'", process.env.ALLOWED_ORIGINS?.split(',') || '*'].flat(),
        },
    },
    hsts: {
        maxAge: 31536000, // 1년
        includeSubDomains: true,
        preload: true
    },
    crossOriginEmbedderPolicy: false, // 프론트엔드 호환성
    crossOriginResourcePolicy: { policy: "cross-origin" }
}));

// CORS 설정
app.use(cors({
    origin: function (origin, callback) {
        // 개발 환경에서는 모든 origin 허용
        if (process.env.NODE_ENV === 'development' || !origin) {
            return callback(null, true);
        }
        
        // 허용된 origin 목록
        const allowedOrigins = process.env.ALLOWED_ORIGINS?.split(',') || [
            'https://bohyung.co.kr',
            'http://localhost:3000',
            'http://127.0.0.1:3000'
        ];
        
        // origin이 허용 목록에 있거나 와일드카드인 경우
        if (allowedOrigins.includes('*') || allowedOrigins.includes(origin)) {
            callback(null, true);
        } else {
            // 프로덕션 환경에서도 일단 허용 (보안 강화 필요 시 수정)
            callback(null, true);
        }
    },
    credentials: true,
    methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization', 'X-Requested-With']
}));

// Body 파서
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true, limit: '10mb' }));

// MSA 대시보드 및 테스트 페이지 서빙
app.get('/msa-dashboard.html', (req, res) => {
    res.sendFile(path.join(__dirname, '..', 'msa-dashboard.html'));
});

app.get('/msa-test-center.html', (req, res) => {
    res.sendFile(path.join(__dirname, '..', 'msa-test-center.html'));
});

app.get('/mobile-platform.html', (req, res) => {
    res.sendFile(path.join(__dirname, '..', 'mobile-platform.html'));
});

app.get('/index-msa.html', (req, res) => {
    res.sendFile(path.join(__dirname, '..', 'index-msa.html'));
});

// 정적 파일 서빙 (프론트엔드)
app.use(express.static(path.join(__dirname, '..'), {
    setHeaders: (res, filePath) => {
        // manifest.json은 올바른 Content-Type 설정
        if (filePath.endsWith('manifest.json')) {
            res.setHeader('Content-Type', 'application/manifest+json');
            res.setHeader('Cache-Control', 'public, max-age=3600'); // 1시간
        }
        // 정적 리소스는 장기 캐싱
        else if (filePath.match(/\.(css|js|png|jpg|jpeg|webp|svg|woff|woff2)$/)) {
            res.setHeader('Cache-Control', 'public, max-age=31536000, immutable'); // 1년
        }
        // HTML은 짧은 캐싱
        else if (filePath.endsWith('.html')) {
            res.setHeader('Cache-Control', 'public, max-age=3600'); // 1시간
        }
        // JSON은 no-cache
        else if (filePath.endsWith('.json')) {
            res.setHeader('Cache-Control', 'no-cache, must-revalidate');
        }
    }
}));

// Rate Limiting 미들웨어
const { apiLimiter, authLimiter } = require('./middleware/rateLimiter');

// 전역 API Rate Limiting
app.use('/api', apiLimiter);

// 로깅 미들웨어 (개발 환경)
if (process.env.NODE_ENV === 'development') {
    const morgan = require('morgan');
    app.use(morgan('dev'));
}

// ============================================================================
// 라우트 설정
// ============================================================================

// 헬스 체크 (인증 불필요)
app.use('/health', healthRoutes);

// 인증 라우트 (인증 불필요, Rate Limiting 적용)
app.use('/api/auth', authLimiter, authRoutes);

// API 라우트
app.use('/api/enforcement', enforcementRoutes);
app.use('/api/payment', paymentRoutes);
app.use('/api/admin', adminRoutes);
app.use('/api/reward', rewardRoutes);
app.use('/api/tag', tagRoutes);
app.use('/api/user', userRoutes);
app.use('/api/upload', uploadRoutes);

// ============================================================================
// 에러 핸들링 미들웨어
// ============================================================================

// 404 핸들러
app.use((req, res) => {
    res.status(404).json({
        success: false,
        message: '요청한 리소스를 찾을 수 없습니다.'
    });
});

// 전역 에러 핸들러
app.use((err, req, res, next) => {
    console.error('에러 발생:', err);
    
    res.status(err.status || 500).json({
        success: false,
        message: err.message || '서버 오류가 발생했습니다.',
        error: process.env.NODE_ENV === 'development' ? err.stack : undefined
    });
});

// ============================================================================
// 서버 시작
// ============================================================================

// 데이터베이스 연결 확인 (선택적 - 연결 실패해도 서버는 시작)
db.getConnection()
    .then(() => {
        console.log('✅ 데이터베이스 연결 성공');
        startServer();
    })
    .catch((error) => {
        console.warn('⚠️  데이터베이스 연결 실패:', error.message);
        console.warn('⚠️  일부 기능은 데이터베이스 없이도 작동할 수 있습니다.');
        console.warn('⚠️  서버를 계속 시작합니다...');
        startServer();
    });

function startServer() {
    // 서버 시작
    // 서버 시작 (로컬 개발용)
    app.listen(PORT, () => {
        console.log('');
        console.log('════════════════════════════════════════════════════════');
        console.log(`🚀 SafeTag 서버가 포트 ${PORT}에서 실행 중입니다.`);
        console.log('════════════════════════════════════════════════════════');
        console.log(`📱 프론트엔드: http://localhost:${PORT}`);
        console.log(`📋 관리자 페이지: http://localhost:${PORT}/admin.html`);
        console.log(`🔧 API: http://localhost:${PORT}/api`);
        console.log(`🏥 헬스 체크: http://localhost:${PORT}/health`);
        console.log('════════════════════════════════════════════════════════');
        console.log('');
        console.log('✅ 서버가 정상적으로 실행되었습니다!');
        console.log('✅ 브라우저에서 위 주소로 접속하세요.');
        console.log('');
        console.log('📱 휴대폰에서 접속하려면:');
        console.log('   1. "📱_모바일접속주소확인.bat" 파일을 실행하세요');
        console.log('   2. 표시된 주소를 휴대폰 브라우저에 입력하세요');
        console.log('   3. 컴퓨터와 휴대폰이 같은 Wi-Fi에 연결되어 있어야 합니다');
        console.log('');
    });
}

// Graceful shutdown
process.on('SIGTERM', () => {
    console.log('SIGTERM 신호 수신, 서버 종료 중...');
    db.end();
    process.exit(0);
});

module.exports = app;

