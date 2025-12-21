export interface AuthSession {
    id: string;
    password_retries: number;
    userId?: string;
    refreshTokenHash?: string;
    refreshTokenExpiry?: number;
    status?: 'pending' | 'authenticated' | 'expired';
}
