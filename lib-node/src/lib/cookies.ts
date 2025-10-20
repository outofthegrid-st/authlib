import type { Response } from "express";


export interface ICookieOptions {
  /** Convenient option for setting the expiry time relative to the current time in **milliseconds**. */
  maxAge?: number;

  /** Indicates if the cookie should be signed. */
  signed?: boolean;

  /** Expiry date of the cookie in GMT. If not specified (undefined), creates a session cookie. */
  expires?: Date;

  /** Flags the cookie to be accessible only by the web server. */
  httpOnly?: boolean;

  /** Path for the cookie. Defaults to “/”. */
  path?: string;

  /** Domain name for the cookie. Defaults to the domain name of the app. */
  domain?: string;

  /** Marks the cookie to be used with HTTPS only. */
  secure?: boolean;

  /**
   * Value of the “SameSite” Set-Cookie attribute.
   * @link https://tools.ietf.org/html/draft-ietf-httpbis-cookie-same-site-00#section-4.1.1.
   */
  sameSite?: boolean | "lax" | "strict" | "none";

  /**
   * Value of the “Priority” Set-Cookie attribute.
   * @link https://datatracker.ietf.org/doc/html/draft-west-cookie-priority-00#section-4.3
   */
  priority?: "low" | "medium" | "high";

  /** Marks the cookie to use partioned storage. */
  partitioned?: boolean;
}


export class Cookie {
  private readonly _name: string;
  private readonly _value: string;
  private readonly _options: ICookieOptions;

  public constructor(name: string, value: string, _options?: ICookieOptions) {
    this._name = name;
    this._value = value;

    this._options = {
      path: "/",
      sameSite: "lax",
      ..._options,
    };
  }

  public expressWrite(res: Response): void {
    res.cookie(this._name, this._value, this._options);
  }
}
