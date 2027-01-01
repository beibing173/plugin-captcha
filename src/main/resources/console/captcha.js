(function(){
    'use strict';
    // 前端脚本版本：与服务端下发版本一起显示，用来一眼识别 CDN/浏览器缓存了旧登录页
    var SCRIPT_VERSION='1.3.1';
    window.__captchaVersion=SCRIPT_VERSION;
    var config=null;
    var params=new URLSearchParams(location.search);
    var skipped=false;
    var geetestCaptcha=null;   // 极验 v4 组件实例，用于失败后 reset
    var corptchaWidget=null;   // Corptcha 组件实例，用于 reset/destroy
    var submittingUntil=0;     // 提交窗口：期间不清字段，避免把正在序列化的表单清空
    var skipFlag=false;
    var loadedScripts={};      // 已加载成功的外链脚本，组件重建时不再重复插入 script 标签

    /**
     * 第三方一次性凭证统一登记表。
     * 极验是四个配套字段；Cap / Corptcha 是单个 token。新增服务商只需在这里登记字段与时效，
     * 提交守卫、残留巡检、组件重置、启动清理全部走同一套逻辑，避免漏改分支造成重复提交。
     */
    var TOKEN_SPECS={
        geetest:{name:'geetest',fields:['lot_number','captcha_output','pass_token','gen_time'],
            idField:'lot_number',maxAge:60000},
        cap:{name:'cap',fields:['cap-token'],idField:'cap-token',maxAge:540000},
        corptcha:{name:'corptcha',fields:['corptcha-token'],idField:'corptcha-token',
            maxAge:600000}
    };
    var tokenValue=null;       // 本次验证结果：geetest 为对象，cap/corptcha 为字符串；只存内存
    var tokenOkAt=0;           // 本次验证成功时间
    var submittedIds=[];       // 本页已提交凭证的标识（不含完整令牌），用于识别被恢复的旧凭证

    function log(){var a=['[Captcha]'];for(var i=0;i<arguments.length;i++)a.push(arguments[i]);console.log.apply(console,a);}
    function q(name){return params.get(name);}
    function tokenSpec(){return config?TOKEN_SPECS[config.provider]:null;}

    /** 始终定位真正承载账号密码的表单，避免把隐藏字段插到页面上第一个 form。 */
    function activeForm(){
        var forms=document.querySelectorAll('form');
        // 最可信的登录表单：同时含有密码框与账号/邮箱输入框
        for(var i=0;i<forms.length;i++){
            var f=forms[i];
            if(f.querySelector('input[type="password"],input[name="plainPassword"],input[name="password"]')
                &&f.querySelector('input[name="username"],input[name="email"],input[type="text"],input[type="email"]'))return f;
        }
        var a=anchorInput();
        return (a&&a.closest('form'))||forms[0]||document.body;
    }

    function pwInputs(){
        var inputs=document.querySelectorAll('input[type="password"]');
        var result=[];
        for(var i=0;i<inputs.length;i++)if(inputs[i].closest('form'))result.push(inputs[i]);
        return result;
    }
    function anchorInput(){
        var pws=pwInputs();
        if(pws.length>0)return pws.length>=2?pws[pws.length-1]:pws[0];
        // Halo 改版兜底：不再只依赖 type=password 的输入框
        var alt=document.querySelector('form #plainPassword')
            ||document.querySelector('form input[name="plainPassword"]')
            ||document.querySelector('form input[name="password"]');
        if(alt)return alt;
        var form=document.querySelector('form');
        return form?form.querySelector('input[type="text"],input[type="email"]'):null;
    }
    function ensureWidget(){
        var input=anchorInput();if(!input)return null;
        var w=document.getElementById('captcha-widget');if(w)return w;
        w=document.createElement('div');w.id='captcha-widget';
        w.style.cssText='margin:12px 0 4px 0;padding:8px 0;min-height:50px;max-width:400px;';
        var c=input.closest('.form-input-stack')||input.closest('.form-input')||input.parentElement;
        if(c&&c.parentElement)c.parentElement.insertBefore(w,c.nextSibling);
        else(input.parentElement||document.body).appendChild(w);
        return w;
    }
    function showNotice(msg){
        var w=document.getElementById('captcha-widget');
        if(!w||!w.parentElement)return;
        var old=document.getElementById('captcha-notice');if(old)old.remove();
        var n=document.createElement('div');n.id='captcha-notice';n.textContent=msg;
        n.style.cssText='margin:0 0 8px 0;padding:8px 10px;border-radius:4px;background:#fff3f3;color:#c0392b;font-size:13px;line-height:1.6;max-width:400px;';
        w.parentElement.insertBefore(n,w);
    }
    /** 服务端精确原因单独成块，方便截图/复制给开发者排查。 */
    function showDiagnostic(reason){
        var w=document.getElementById('captcha-widget');
        if(!w||!w.parentElement)return;
        var old=document.getElementById('captcha-diagnostic');if(old)old.remove();
        var box=document.createElement('div');box.id='captcha-diagnostic';
        box.style.cssText='margin:0 0 8px 0;padding:8px 10px;border:1px solid #e3c07b;'
            +'border-radius:4px;background:#fffbf0;color:#8a5a00;font-size:12px;line-height:1.6;'
            +'max-width:400px;word-break:break-all;user-select:text;';
        var title=document.createElement('div');title.textContent='【排障信息】请把这段内容发给插件作者：';
        title.style.cssText='font-weight:600;margin-bottom:4px;';
        var text=document.createElement('div');text.textContent=reason;
        text.style.cssText='font-family:monospace;';
        box.appendChild(title);box.appendChild(text);
        var ver=document.createElement('div');
        ver.style.cssText='margin-top:6px;padding-top:6px;border-top:1px solid #e3c07b;font-size:11px;';
        var backend=(config&&config.pluginVersion)||'未知';
        ver.textContent='版本：服务端 '+backend+' / 前端脚本 '+SCRIPT_VERSION;
        if(backend!=='未知'&&backend!==SCRIPT_VERSION){
            ver.textContent+='（不一致：CDN 或浏览器缓存了旧登录页，插件已自动带随机参数重新加载；'
                +'若仍不一致请在 CDN 控制台刷新 /login 后 Ctrl+F5）';
        }
        box.appendChild(ver);
        w.parentElement.insertBefore(box,w);
    }
    function resetWidget(w,msg){
        if(!w)return;
        delete w.dataset.loading;delete w.dataset.rendering;
        w.dataset.failed='1';
        w.innerHTML='';
        w.style.cssText='margin:12px 0 4px 0;padding:8px 0;min-height:50px;max-width:400px;';
        var box=document.createElement('div');
        box.style.cssText='display:flex;align-items:center;gap:10px;flex-wrap:wrap;font-size:13px;color:#c0392b;';
        var text=document.createElement('span');text.textContent=msg;
        var btn=document.createElement('button');btn.type='button';btn.textContent='点击重试';
        btn.style.cssText='height:30px;padding:0 10px;border:1px solid #d9d9d9;border-radius:4px;background:#fff;cursor:pointer;';
        btn.onclick=function(){
            w.innerHTML='';delete w.dataset.failed;
            tryRender();
        };
        box.appendChild(text);box.appendChild(btn);w.appendChild(box);
    }
    function tryRender(){
        if(!config||!config.enabled||skipped)return;
        if(!anchorInput())return;
        var w=document.getElementById('captcha-widget');
        // rendering 防止 MutationObserver / 定时器在渲染窗口内重入，避免验证码图片被反复刷新
        if(w&&w.dataset.rendering==='1')return;
        if(w&&w.children.length>0)return;
        if(w&&w.dataset.loading==='1')return;
        if(w&&w.dataset.failed==='1')return;
        if(!w){w=ensureWidget();if(!w)return;}
        w.dataset.loading='1';w.dataset.rendering='1';
        log('rendering '+config.provider);
        var fail=function(msg){
            var cur=document.getElementById('captcha-widget');
            // 页面可能被 SPA 重建，容器已不存在时不能解引用 dataset
            if(!cur){log('render failed but widget gone',msg);return;}
            delete cur.dataset.rendering;
            resetWidget(cur,msg);
        };
        if(config.provider==='geetest'&&config.geetestId){
            loadScript('https://static.geetest.com/v4/gt4.js',function(){
                w=document.getElementById('captcha-widget');if(!w)return;
                if(window.initGeetest4){
                    window.initGeetest4({captchaId:config.geetestId,product:'float'},function(c){
                        w=document.getElementById('captcha-widget');if(!w)return;
                        c.appendTo('#captcha-widget');
                        geetestCaptcha=c;
                        c.onReady(function(){
                            w=document.getElementById('captcha-widget');
                            if(w){delete w.dataset.loading;delete w.dataset.rendering;}
                            log('geetest READY');
                        });
                        c.onError(function(e){
                            log('geetest ERROR',JSON.stringify(e));
                            fail('极验验证组件初始化失败，点击重试');
                        });
                        c.onSuccess(function(){
                            var v=c.getValidate();
                            if(!v||!v.lot_number||!v.captcha_output||!v.pass_token||!v.gen_time){
                                log('geetest SUCCESS but getValidate incomplete');return;
                            }
                            // 凭证只留在内存里。过早写进 DOM 会被页面其它脚本改写、
                            // 或在用户犹豫/重复点击时被复用。
                            clearHidden(true);
                            acceptToken(v);
                            log('geetest SUCCESS','lot='+v.lot_number.length,'out='+v.captcha_output.length,
                                'pass='+v.pass_token.length,'gen='+v.gen_time);
                        });
                    });
                }else{fail('极验脚本已加载但初始化接口缺失，点击重试');}
            },function(){fail('极验验证脚本加载失败（网络或 CSP 拦截），点击重试');});
        }else if(config.provider==='cap'){
            if(!config.capApiEndpoint){
                fail('Cap 服务端地址未配置，请在插件设置里填写站点密钥端点');return;
            }
            loadScript(config.capWidgetScriptUrl||'https://cdn.jsdelivr.net/npm/cap-widget@0.1.71',
                function(){
                    w=document.getElementById('captcha-widget');if(!w)return;
                    renderCapWidget(w);
                    delete w.dataset.loading;delete w.dataset.rendering;
                    log('cap widget rendered');
                },function(){
                    fail('Cap 验证组件脚本加载失败（jsDelivr 国内可能被拦截，'
                        +'可在插件设置里改成自托管地址），点击重试');
                });
        }else if(config.provider==='corptcha'){
            if(!config.corptchaSiteKey){
                fail('Corptcha 站点 ID 未配置：请在插件设置里填写控制台的 Site ID（cpt_ 开头）');return;
            }
            loadScript(config.corptchaWidgetScriptUrl
                ||'https://res.25y.cn/corptcha/corptcha.iife.js',function(){
                    w=document.getElementById('captcha-widget');if(!w)return;
                    if(!window.Corptcha||!window.Corptcha.render){
                        fail('Corptcha SDK 已加载但初始化接口缺失，点击重试');return;
                    }
                    renderCorptchaWidget(w);
                    delete w.dataset.loading;delete w.dataset.rendering;
                    log('corptcha widget rendered');
                },function(){
                    fail('Corptcha 验证组件脚本加载失败（网络或 CSP 拦截，'
                        +'可在插件设置里改成自托管地址），点击重试');
                });
        }else if(config.provider==='cloudflare'&&config.cloudflareSiteKey){
            loadScript('https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit',function(){
                w=document.getElementById('captcha-widget');if(!w||!window.turnstile){
                    fail('Turnstile 脚本已加载但组件缺失，点击重试');return;
                }
                window.turnstile.render('#captcha-widget',{sitekey:config.cloudflareSiteKey});
                delete w.dataset.loading;delete w.dataset.rendering;
            },function(){fail('Turnstile 验证脚本加载失败（网络或 CSP 拦截），点击重试');});
        }else if(config.provider==='local'){
            renderLocalCaptcha(w);
        }else{
            fail('验证配置不完整，请在插件设置里检查服务商与密钥');
        }
    }
    /** 验证成功：凭证只进内存，绝不提前落到 DOM 隐藏字段。 */
    function acceptToken(value){
        tokenValue=value;tokenOkAt=Date.now();
    }
    /** Cap 组件：<cap-widget> 求解 PoW 后给一次性令牌，只在内存里保存。 */
    function renderCapWidget(w){
        w.innerHTML='';
        var el=document.createElement('cap-widget');
        el.setAttribute('data-cap-api-endpoint',config.capApiEndpoint);
        el.setAttribute('data-cap-hidden-field-name','cap-token');
        el.style.cssText='display:block;max-width:400px;';
        el.addEventListener('solve',function(e){
            var t=e&&e.detail&&e.detail.token;
            if(!t){log('cap SOLVE without token');return;}
            // 组件会自动往 form 注入 cap-token；插件改为只在内存保留令牌，
            // 提交前最后一刻再写入，避免登录失败后旧令牌被恢复并重复提交。
            clearHidden(true);
            acceptToken(t);
            log('cap SOLVE','len='+t.length);
        });
        w.appendChild(el);
    }
    /** Corptcha 组件：官方 SDK 渲染后 onSuccess 返回一次性 token。 */
    function renderCorptchaWidget(w){
        w.innerHTML='';
        var el=document.createElement('div');el.id='corptcha-widget';
        el.style.cssText='min-height:60px;max-width:400px;';
        w.appendChild(el);
        try{
            corptchaWidget=window.Corptcha.render(el,{
                apiBaseUrl:config.corptchaApiBaseUrl||'https://cpt-api.25y.cn',
                siteKey:config.corptchaSiteKey,
                purpose:config.corptchaPurpose||'login',
                language:'zh-CN',
                appearance:'normal',
                theme:{mode:'auto'},
                autoExecute:false,
                onSuccess:function(t){
                    if(!t){log('corptcha SUCCESS without token');return;}
                    clearHidden(true);
                    acceptToken(t);
                    log('corptcha SUCCESS','len='+t.length);
                },
                onError:function(e){
                    log('corptcha ERROR',e&&e.errorCode,e&&e.message);
                    showNotice('Corptcha 验证失败：'+(e&&e.message?e.message:'请重试'));
                },
                onExpired:function(){
                    // token 过期时必须弃用内存里的旧令牌并重置组件，否则会提交已失效凭证
                    tokenValue=null;tokenOkAt=0;clearHidden(true);
                    try{if(corptchaWidget&&corptchaWidget.reset)corptchaWidget.reset();}
                    catch(err){log('corptcha reset failed',err);}
                    showToast('验证已失效，请重新完成人机验证');
                }
            });
        }catch(e){
            log('corptcha render failed',e);
            resetWidget(w,'Corptcha 验证组件初始化失败，点击重试');
        }
    }
    function renderLocalCaptcha(w){
        w.innerHTML='';
        w.style.cssText='margin:12px 0 4px 0;padding:8px 0;min-height:50px;max-width:400px;display:flex;align-items:center;gap:10px;flex-wrap:wrap;';
        var imgUrl=config.captchaImageUrl||'/captcha_image';
        var img=document.createElement('img');
        img.src=imgUrl+'?t='+Date.now();
        img.alt='验证码';
        img.style.cssText='height:44px;border:1px solid #d9d9d9;border-radius:4px;cursor:pointer;';
        img.title='点击刷新验证码';
        var input=document.createElement('input');
        input.type='text';input.name='captcha_code';
        var codeLength=config.localCaptchaLength||6;
        input.placeholder='请输入验证码';input.maxLength=codeLength;input.minLength=codeLength;
        input.style.cssText='height:44px;width:120px;padding:0 10px;border:1px solid #d9d9d9;border-radius:4px;font-size:15px;letter-spacing:3px;text-align:center;outline:none;';
        input.onfocus=function(){this.style.borderColor='#4e8bf5';};
        input.onblur=function(){this.style.borderColor='#d9d9d9';};
        var refreshBtn=document.createElement('button');refreshBtn.type='button';
        refreshBtn.innerHTML='<svg viewBox="0 0 16 16" width="16" height="16" fill="currentColor"><path d="M8 3a5 5 0 1 0 4.546 2.914.5.5 0 0 1 .908-.417A6 6 0 1 1 8 2v1z"/><path d="M8 4.466V.534a.25.25 0 0 1 .41-.192l2.36 1.966c.12.1.12.284 0 .384L8.41 4.658A.25.25 0 0 1 8 4.466z"/></svg>';
        refreshBtn.title='刷新验证码';
        refreshBtn.style.cssText='height:44px;width:44px;border:1px solid #d9d9d9;border-radius:4px;background:#fff;cursor:pointer;display:flex;align-items:center;justify-content:center;';
        var refreshCaptcha=function(){img.src=imgUrl+'?t='+Date.now();img.style.opacity='1';img.alt='验证码';input.value='';input.focus();};
        img.onclick=refreshCaptcha;refreshBtn.onclick=refreshCaptcha;
        img.onerror=function(){
            this.style.opacity='0.5';this.alt='验证码加载失败';
            showNotice('验证码图片加载失败（可能被限流），点击图片或刷新按钮重试');
        };
        w.refreshCaptcha=refreshCaptcha;
        w.appendChild(img);w.appendChild(input);w.appendChild(refreshBtn);
        delete w.dataset.loading;delete w.dataset.rendering;
        log('local captcha rendered');
    }
    /** 外链脚本失败/超时必须解除 loading 状态并移除失败标签，否则验证框会永久空白。 */
    function loadScript(url,cb,onFail){
        if(loadedScripts[url]==='1'){if(cb)cb();return;}
        var s=document.createElement('script');s.src=url;
        var done=false;
        var fail=function(){if(done)return;done=true;if(s.parentNode)s.remove();if(onFail)onFail();};
        s.onload=function(){if(done)return;done=true;loadedScripts[url]='1';if(cb)cb();};
        s.onerror=function(){log('FAILED',url);fail();};
        setTimeout(function(){if(!done){log('TIMEOUT',url);fail();}},15000);
        document.head.appendChild(s);
    }
    /** 令牌短指纹，仅用于识别 DOM 里残留的是不是已消费过的那一份，不存明文。 */
    function tokenFingerprint(t){return t.length+':'+t.slice(0,8)+':'+t.slice(-8);}
    /** 把字段值变成本页已提交记录的标识：极验用 lot_number，单令牌用短指纹。 */
    function idOfValue(spec,value){
        return spec.idField==='lot_number'?value:tokenFingerprint(value);
    }
    /** 提交前最后一刻才把配套字段写进真正提交的表单，保证同源、同批次、最新。 */
    function applyTokenFields(form){
        var spec=tokenSpec();
        if(!spec||!tokenValue||!form||form===document.body)return false;
        spec.fields.forEach(function(k){
            var el=form.querySelector('input[name="'+k+'"]');
            if(!el){
                el=document.createElement('input');el.type='hidden';el.name=k;
                el.setAttribute('data-captcha-field','1');form.appendChild(el);
            }
            // clearHidden() 会禁用第三方 SDK 自己注入的字段，写入前必须恢复
            if(el.disabled)el.disabled=false;
            el.value=(typeof tokenValue==='string')?tokenValue:(tokenValue[k]||'');
        });
        var keyField=tokenValue&&typeof tokenValue==='string'
            ?tokenValue:(tokenValue&&tokenValue[spec.idField]);
        if(keyField)submittedIds.push(idOfValue(spec,keyField));
        submittingUntil=Date.now()+3000;
        return true;
    }
    /** 提交后立刻作废凭证，杜绝同页重复提交复用同一份令牌。 */
    function consumeToken(){tokenValue=null;tokenOkAt=0;clearHidden(true);}
    function tokenStale(){
        var spec=tokenSpec();
        return !!spec&&tokenOkAt>0&&(Date.now()-tokenOkAt>spec.maxAge);
    }
    /** 提交守卫用的当前凭证状态：缺凭证 / 已过期 / 被恢复的旧凭证 / 可用。 */
    function tokenStatus(form){
        var spec=tokenSpec();
        var stale=tokenStale();
        var el=form&&form.querySelector
            ?form.querySelector('input[name="'+spec.idField+'"]'):null;
        var reused=!!(el&&el.value&&submittedIds.indexOf(idOfValue(spec,el.value))>=0);
        if(stale)return {ok:false,msg:'验证已失效，请重新完成人机验证'};
        if(reused)return {ok:false,msg:'验证凭证已使用，请重新完成人机验证'};
        if(!tokenValue)return {ok:false,msg:'请先通过人机验证'};
        return {ok:true};
    }
    function fieldLot(form){
        var el=form&&form.querySelector?form.querySelector('input[name="lot_number"]'):null;
        return el?el.value:'';
    }
    function alreadySubmitted(lot){return !!lot&&submittedIds.indexOf(lot)>=0;}
    function isCaptchaVerified(){
        if(skipped)return true;
        if(!config||!config.enabled)return true;
        var form=activeForm();
        if(!form)return true;
        var spec=tokenSpec();
        if(spec)return !!tokenValue&&!tokenStale();
        if(config.provider==='cloudflare'){
            var el=form.querySelector('input[name="cf-turnstile-response"]');
            if(el&&el.value)return true;
            var w=document.getElementById('captcha-widget');
            if(w&&window.turnstile&&window.turnstile.getResponse)return !!window.turnstile.getResponse(w);
            return false;
        }
        if(config.provider==='local'){
            var el=form.querySelector('input[name="captcha_code"]');
            var expectedLength=config.localCaptchaLength||6;
            return !!(el&&el.value.trim().length===expectedLength);
        }
        return true;
    }
    function showToast(msg){
        var existing=document.getElementById('captcha-toast');
        if(existing)existing.remove();
        var toast=document.createElement('div');
        toast.id='captcha-toast';toast.textContent=msg;
        toast.style.cssText='position:fixed;top:20px;left:50%;transform:translateX(-50%);z-index:99999;'
            +'background:#f56c6c;color:#fff;padding:10px 24px;border-radius:6px;font-size:14px;'
            +'box-shadow:0 4px 12px rgba(0,0,0,.15);animation:captchaToastIn .3s ease;pointer-events:none;';
        var style=document.createElement('style');
        style.textContent='@keyframes captchaToastIn{from{opacity:0;transform:translateX(-50%) translateY(-10px)}to{opacity:1;transform:translateX(-50%) translateY(0)}}';
        document.head.appendChild(style);
        document.body.appendChild(toast);
        setTimeout(function(){toast.style.opacity='0';toast.style.transition='opacity .3s ease';
            setTimeout(function(){if(toast.parentNode)toast.remove();},300);},2500);
    }
    /**
     * 全文档清空残留凭证，不依赖 activeForm() 的动态结果。
     * 插件自建的隐藏字段直接移除；第三方 SDK 自己注入的字段清空并 disabled，
     * 这样即使 Halo 用 new FormData(form) 或 fetch 提交，也不会把旧值序列化进去。
     */
    function clearHidden(hard){
        var els=document.querySelectorAll('input[name="lot_number"],input[name="captcha_output"],'
            +'input[name="pass_token"],input[name="gen_time"],input[name="cf-turnstile-response"],'
            +'input[name="cap-token"],input[name="corptcha-token"]');
        for(var i=0;i<els.length;i++){
            var el=els[i];
            if(el.getAttribute('data-captcha-field')==='1'){
                if(hard)el.remove();else el.value='';
                continue;
            }
            el.value='';
            if(hard)el.disabled=true;
        }
        tokenValue=null;tokenOkAt=0;
    }
    function resetVerification(){
        clearHidden(true);
        tokenValue=null;tokenOkAt=0;
        var spec=tokenSpec();
        if(spec&&(config.provider==='cap'||config.provider==='corptcha')){
            // 移除旧组件，由 tryRender 重新创建，确保拿到全新的质询与令牌
            if(config.provider==='corptcha'&&corptchaWidget){
                try{if(corptchaWidget.destroy)corptchaWidget.destroy();}
                catch(e){log('corptcha destroy failed',e);}
                corptchaWidget=null;
            }
            var cw=document.getElementById('captcha-widget');
            if(cw){cw.innerHTML='';delete cw.dataset.loading;
                delete cw.dataset.rendering;delete cw.dataset.failed;}
        }
        if(config&&config.provider==='geetest'&&geetestCaptcha){
            try{if(geetestCaptcha.reset)geetestCaptcha.reset();}catch(e){log('geetest reset failed',e);}
        }
        if(config&&config.provider==='cloudflare'&&window.turnstile){
            var w=document.getElementById('captcha-widget');
            try{if(w&&window.turnstile.reset)window.turnstile.reset(w);}catch(e){log('turnstile reset failed',e);}
        }
    }
    /** 管理员开启应急放行后，达到失败阈值会出现这里的跳过按钮。 */
    function showSkipButton(){
        if(!config||!config.enabled||!config.allowSkip||skipped)return;
        if(!(config.skipEligible||skipFlag||q('captcha_skip')==='1'))return;
        var w=document.getElementById('captcha-widget');if(!w)return;
        if(document.getElementById('captcha-skip-btn'))return;
        var btn=document.createElement('button');
        btn.id='captcha-skip-btn';btn.type='button';btn.textContent='跳过人机验证并继续';
        btn.style.cssText='height:34px;padding:0 14px;border:1px solid #d9d9d9;border-radius:4px;'
            +'background:#fff;color:#555;cursor:pointer;font-size:13px;';
        btn.onclick=function(){
            skipped=true;
            var form=activeForm();
            if(form&&form.requestSubmit)form.requestSubmit();
            else if(form)form.dispatchEvent(new Event('submit',{cancelable:true,bubbles:true}));
        };
        w.appendChild(btn);
    }
    /**
     * 绑在 document 的捕获阶段：Halo 登录页是前端框架渲染的，表单可能被重建，
     * 绑在具体 form 上会失效。用 e.target 拿真正提交的表单。
     */
    function bindFormGuard(){
        if(document.documentElement.dataset.captchaGuarded==='1')return;
        document.documentElement.dataset.captchaGuarded='1';
        document.addEventListener('submit',function(e){
            var form=e.target;
            if(!form||form.tagName!=='FORM')form=activeForm();
            if(skipped)return;
            var spec=tokenSpec();
            if(spec){
                var state=tokenStatus(form);
                if(!state.ok){
                    e.preventDefault();e.stopPropagation();
                    clearHidden(true);resetVerification();
                    showToast(state.msg);
                    return;
                }
                if(!applyTokenFields(form)){
                    e.preventDefault();e.stopPropagation();
                    showToast('无法写入验证参数，请刷新页面重试');return;
                }
                // 延迟作废：表单序列化在当前任务结束后立即完成，1000ms 后清掉隐藏字段与内存凭证，
                // 既不影响本次提交，又能阻止同页重复提交复用同一份令牌。
                setTimeout(consumeToken,1000);
                return;
            }
            if(!isCaptchaVerified()){
                e.preventDefault();
                e.stopPropagation();
                showToast('请先通过人机验证');
            }
        },true);
        log('form guard bound');
    }
    /**
     * SPA 场景下登录失败可能不整页刷新，旧隐藏字段一直留在 DOM 里。
     * 提交窗口结束后，只要发现已提交过的凭证还残留在文档里就强制清掉。
     */
    function purgeStaleCredentials(){
        if(!config)return;
        if(Date.now()<submittingUntil)return;
        var spec=tokenSpec();
        if(!spec)return;
        // 登录页挂了很久没刷新：内存凭证早已超过时效，主动作废并重置组件
        if(tokenValue&&tokenStale()){
            log('expiring idle '+spec.name+' credential');
            clearHidden(true);resetVerification();return;
        }
        if(submittedIds.length===0)return;
        // 全文档扫描：SDK 可能把隐藏字段注入到 form 之外，只查 form 会漏
        var els=document.querySelectorAll('input[name="'+spec.idField+'"]');
        for(var i=0;i<els.length;i++){
            if(els[i].value&&submittedIds.indexOf(idOfValue(spec,els[i].value))>=0){
                log('purging used '+spec.name+' credential left in DOM');
                clearHidden(true);resetVerification();
                showToast('验证凭证已使用，请重新完成人机验证');return;
            }
        }
    }
    /** 清掉插件自己的查询参数，避免用户刷新页面时反复弹出上一次的错误提示。 */
    function cleanUrlParams(){
        try{
            var u=new URL(location.href);
            ['captcha_error','captcha_fails','captcha_skip','captcha_reason','captcha_reset']
                .forEach(function(k){u.searchParams.delete(k);});
            history.replaceState(null,'',u.pathname+u.search+u.hash);
        }catch(e){log('clean url failed',e);}
    }
    /** 带随机参数重载本页：URL 变了 CDN 必然回源，无需手动去控制台刷新。 */
    function bustCache(){
        try{
            var u=new URL(location.href);
            if(u.searchParams.has('_capBust'))return false;
            ['captcha_error','captcha_fails','captcha_skip','captcha_reason','captcha_reset']
                .forEach(function(k){u.searchParams.delete(k);});
            u.searchParams.set('_capBust',String(Date.now()));
            location.replace(u.toString());
            return true;
        }catch(e){log('cache bust failed',e);return false;}
    }
    /**
     * 彻底解决 CDN 缓存旧登录页：/login 的 HTML（内联着本脚本）可能被 CDN 缓存，
     * 页面里 __captchaConfig.pluginVersion 会跟着一起变旧，光靠页面内比对查不出来。
     * 因此用独立探针端点拿服务端真实版本；不一致就自动绕缓存重载。
     * 探针每次带随机参数且 no-store，CDN 不会缓存它。
     */
    function checkRuntimeVersion(){
        if(typeof fetch!=='function')return;
        try{
            fetch('/captcha_version?t='+Date.now(),{cache:'no-store'})
                .then(function(r){return r.ok?r.json():null;})
                .then(function(d){
                    if(!d||!d.version||d.version===SCRIPT_VERSION)return;
                    log('runtime version mismatch server='+d.version+' script='+SCRIPT_VERSION
                        +' - bypassing CDN cache');
                    bustCache();
                }).catch(function(){});
        }catch(e){}
    }
    /** 页面内快速比对：配置与脚本来自不同注入片段时可立即发现错配。 */
    function autoRefreshIfVersionMismatch(){
        var backend=config&&config.pluginVersion;
        if(!backend||backend===SCRIPT_VERSION)return false;
        log('inline version mismatch backend='+backend+' script='+SCRIPT_VERSION);
        return bustCache();
    }
    /** 验证失败重定向回来：按服务商给出准确原因，并重置一次性凭证。 */
    function handleErrorRedirect(){
        if(q('captcha_error')!=='1')return;
        var fails=q('captcha_fails')||'';
        var reason=q('captcha_reason')||'';
        var forceReset=q('captcha_reset')==='1';
        if(q('captcha_skip')==='1'||(config&&config.skipEligible))skipFlag=true;
        var head='人机验证未通过'+(fails?'（连续失败 '+fails+' 次）':'');
        var local=!config||config.provider==='local';
        var msg;
        if(reason)msg=head+'。服务端诊断：'+reason;
        else if(local)msg=head+'，已自动刷新验证码，请重新输入。';
        else msg=head+'，服务端二次校验未通过，已重置验证，请重新完成验证。';
        if(config&&config.allowSkip&&config.skipAfterFailures){
            msg+=' 连续失败 '+config.skipAfterFailures+' 次后可使用「跳过人机验证」。';
        }
        // 服务端检测到重复凭证时，不管服务商都强制重置组件与残留字段
        if(!local||forceReset)resetVerification();
        showNotice(msg);
        if(reason)showDiagnostic(reason);
        cleanUrlParams();
        setTimeout(function(){
            // 只有本地图形验证码需要刷新图片；第三方组件内部也有 img，绝不能误改
            if(local){
                var w=document.getElementById('captcha-widget');
                if(w&&w.refreshCaptcha)w.refreshCaptcha();
                else{
                    var img=document.querySelector('#captcha-widget img');
                    if(img)img.src=(config&&config.captchaImageUrl||'/captcha_image')+'?t='+Date.now();
                }
            }
            showSkipButton();
        },350);
    }
    if(window.__captchaConfig){config=window.__captchaConfig;log('cfg',JSON.stringify(config));}
    else{log('FATAL:no cfg');return;}
    // 版本错配说明 CDN/浏览器给了旧页面，先自动绕缓存重载，不再往下执行旧逻辑
    if(autoRefreshIfVersionMismatch())return;
    checkRuntimeVersion();
    setInterval(function(){tryRender();bindFormGuard();purgeStaleCredentials();showSkipButton();},600);
    new MutationObserver(function(){tryRender();bindFormGuard();showSkipButton();})
        .observe(document.documentElement,{childList:true,subtree:true});
    // 从 bfcache 恢复（浏览器前进/后退）时同样要作废旧凭证
    window.addEventListener('pageshow',function(e){
        if(e.persisted){clearHidden(true);resetVerification();}
    });
    function boot(){
        // 每次登录页加载都是一次新的登录尝试。第三方令牌都是一次性的，
        // 必须无条件清掉浏览器表单恢复 / SDK 残留的旧凭证并重置组件：
        // 上一次登录没成功（密码错、CSRF、会话过期）时 Halo 会跳回 /login，
        // 但不会带 captcha_error，旧隐藏字段就会在十几秒后被再次提交。
        clearHidden(true);resetVerification();
        tryRender();bindFormGuard();showSkipButton();
        setTimeout(handleErrorRedirect,350);
    }
    if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',boot);
    else boot();
})();
