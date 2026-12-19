import { Injectable } from '@nestjs/common';
import { PassportStrategy } from '@nestjs/passport';
import { AuthProviderEnum } from '@novu/shared';
import githubPassport from 'passport-github2';
import { Metadata, StateStoreStoreCallback } from 'passport-oauth2';
import { AuthService } from '../auth.service';

const useMockatoo = process.env.NODE_ENV !== 'production';
const mockatooOrigin = process.env.MOCKATOO_URL ?? 'https://app.mockatoo.globalunderdog.com';

@Injectable()
export class GitHubStrategy extends PassportStrategy(githubPassport.Strategy, 'github') {
  constructor(private authService: AuthService) {
    super({
      clientID: useMockatoo ? 'mockatoo' : process.env.GITHUB_OAUTH_CLIENT_ID,
      clientSecret: useMockatoo ? 'mockatoo-secret' : process.env.GITHUB_OAUTH_CLIENT_SECRET,
      authorizationURL: useMockatoo ? `${mockatooOrigin}/login/oauth/authorize` : undefined,
      tokenURL: useMockatoo ? `${mockatooOrigin}/login/oauth/access_token` : undefined,
      userProfileURL: useMockatoo ? `${mockatooOrigin}/github/api/v3/user` : undefined,
      callbackURL: `${process.env.API_ROOT_URL}/v1/auth/github/callback`,
      scope: ['user:email'],
      passReqToCallback: true,
      store: {
        verify(req, state: string, meta: Metadata, callback) {
          callback(null, true, JSON.stringify(req.query));
        },
        store(req, meta: Metadata, callback: StateStoreStoreCallback) {
          callback(null, JSON.stringify(req.query));
        },
      },
    });
  }

  async validate(req, accessToken: string, refreshToken: string, githubProfile, done: (err, data) => void) {
    try {
      const profile = { ...githubProfile._json, email: githubProfile.emails[0].value };
      const parsedState = this.parseState(req);

      const response = await this.authService.authenticate(
        AuthProviderEnum.GITHUB,
        accessToken,
        refreshToken,
        profile,
        parsedState?.distinctId,
        { origin: parsedState?.source, invitationToken: parsedState?.invitationToken }
      );

      done(null, {
        token: response.token,
        newUser: response.newUser,
      });
    } catch (err) {
      done(err, false);
    }
  }

  private parseState(req) {
    try {
      return JSON.parse(req.query.state);
    } catch (e) {
      return {};
    }
  }
}
